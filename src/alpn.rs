use crate::error::{Error, Result};

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AlpnProtocol(Vec<u8>);

impl AlpnProtocol {
    pub(crate) fn new(value: Vec<u8>) -> Result<Self> {
        if !(1..=u8::MAX as usize).contains(&value.len()) {
            return Err(Error::invalid_input(format!(
                "ALPN protocol length must be in 1..=255, got {}",
                value.len()
            )));
        }
        Ok(Self(value))
    }

    #[inline]
    pub(crate) fn encode(&self, encoded: &mut Vec<u8>) -> Result<()> {
        let len = u8::try_from(self.0.len()).map_err(|_| {
            Error::invalid_input(format!(
                "ALPN protocol length must be in 1..=255, got {}",
                self.0.len()
            ))
        })?;
        if len == 0 {
            return Err(Error::invalid_input(
                "ALPN protocol must not be empty".into(),
            ));
        }
        encoded.push(len);
        encoded.extend_from_slice(&self.0);
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AlpnProtocols(Vec<AlpnProtocol>);

impl AlpnProtocols {
    pub(crate) const H3: &'static [u8; 2] = b"h3";

    /// Performs the server-side ALPN protocol selection.
    pub(crate) fn select<'a>(&self, offered: &'a [u8]) -> Result<&'a [u8]> {
        if offered.is_empty() {
            return Err(Error::invalid_input("empty ALPN offer".into()));
        }

        // Validate wire framing up front so malformed offers never panic or partially match.
        let mut pos = 0;
        while let Some(&len) = offered.get(pos) {
            let len = len as usize;
            if len == 0 {
                return Err(Error::invalid_input("empty ALPN protocol in offer".into()));
            }
            let start = pos + 1;
            let end = start
                .checked_add(len)
                .filter(|&end| end <= offered.len())
                .ok_or_else(|| Error::invalid_input("truncated ALPN protocol in offer".into()))?;
            pos = end;
        }

        for server_proto in &self.0 {
            let mut pos = 0;
            while let Some(&len) = offered.get(pos) {
                let start = pos + 1;
                let end = start + len as usize;
                let Some(client_proto) = offered.get(start..end) else {
                    break;
                };
                if server_proto.0 == client_proto {
                    return Ok(client_proto);
                }
                pos = end;
            }
        }
        Err(Error::other("ALPN selection failed".into()))
    }

    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut out: Vec<u8> = Vec::new();
        for proto in &self.0 {
            proto.encode(&mut out)?;
        }
        Ok(out)
    }
}

impl Default for AlpnProtocols {
    fn default() -> Self {
        Self(vec![AlpnProtocol(Self::H3.to_vec())])
    }
}

impl TryFrom<&[Vec<u8>]> for AlpnProtocols {
    type Error = Error;

    fn try_from(protos: &[Vec<u8>]) -> Result<Self> {
        let mut out = Vec::with_capacity(protos.len());
        for proto in protos {
            out.push(AlpnProtocol::new(proto.clone())?);
        }
        Ok(Self(out))
    }
}

impl TryFrom<&Vec<Vec<u8>>> for AlpnProtocols {
    type Error = Error;

    fn try_from(protos: &Vec<Vec<u8>>) -> Result<Self> {
        Self::try_from(protos.as_slice())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alpn_validates_protocol_lengths() {
        assert!(AlpnProtocols::try_from(&[vec![]][..]).is_err());
        assert!(AlpnProtocols::try_from(&[vec![b'a'; 256]][..]).is_err());

        let min = AlpnProtocols::try_from(&[vec![b'a']][..]).unwrap();
        assert_eq!(min.encode().unwrap(), vec![1, b'a']);

        let max_proto = vec![b'x'; 255];
        let max = AlpnProtocols::try_from(std::slice::from_ref(&max_proto)).unwrap();
        let encoded = max.encode().unwrap();
        assert_eq!(encoded.len(), 256);
        assert_eq!(encoded[0], 255);
        assert_eq!(&encoded[1..], max_proto.as_slice());
        assert_eq!(max.select(&encoded).unwrap(), max_proto.as_slice());
    }

    #[test]
    fn alpn_select_handles_malformed_and_mismatched_offers() {
        let server = AlpnProtocols::try_from(&[b"h3".to_vec(), b"hq-29".to_vec()][..]).unwrap();
        assert!(server.select(&[]).is_err());
        assert!(server.select(&[0]).is_err());
        assert!(server.select(&[3, b'h', b'3']).is_err());
        assert!(server.select(&[2, b'h', b'3', 4, b'b', b'a']).is_err());
        assert!(server.select(&[2, b'h', b'2']).is_err());
        assert_eq!(
            server
                .select(&[5, b'h', b'q', b'-', b'2', b'9', 2, b'h', b'3'])
                .unwrap(),
            b"h3"
        );
    }
}
