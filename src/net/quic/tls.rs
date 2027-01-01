use quinn_proto::crypto::{
    self, ExportKeyingMaterialError, HeaderKey, KeyPair, Keys, PacketKey, UnsupportedVersion,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{ConnectionId, Side, TransportError, TransportErrorCode};
use rustls::AlertDescription;
use rustls::quic::{KeyChange, Secrets, ServerConnection, Space, Version};
use std::any::Any;
use std::sync::Arc;

/// TLS for the connections of an endpoint, as quinn's `QuicServerConfig` with rustls, but each
/// connection gives up what rustls holds for it once its handshake is over. That is some 6 KiB.
/// QUIC needs nothing of it later: it protects packets with keys of its own, and a client has no
/// TLS message to send after its handshake (RFC 9001 sections 4.4 and 6).
pub(crate) struct ServerTls {
    config: Arc<rustls::ServerConfig>,
    quinn: crypto::rustls::QuicServerConfig,
}

impl ServerTls {
    pub(crate) fn new(
        config: Arc<rustls::ServerConfig>,
    ) -> Result<ServerTls, crypto::rustls::NoInitialCipherSuite> {
        let quinn = config.clone().try_into()?;
        Ok(ServerTls { config, quinn })
    }
}

impl crypto::ServerConfig for ServerTls {
    fn initial_keys(
        &self,
        version: u32,
        dst_cid: &ConnectionId,
    ) -> Result<Keys, UnsupportedVersion> {
        self.quinn.initial_keys(version, dst_cid)
    }

    fn retry_tag(&self, version: u32, orig_dst_cid: &ConnectionId, packet: &[u8]) -> [u8; 16] {
        self.quinn.retry_tag(version, orig_dst_cid, packet)
    }

    fn start_session(
        self: Arc<Self>,
        version: u32,
        params: &TransportParameters,
    ) -> Box<dyn crypto::Session> {
        let mut own = Vec::new();
        params.write(&mut own);
        let tls = match version {
            0xff00_001d..=0xff00_0020 => Version::V1Draft,
            _ => Version::V1,
        };
        let handshake = ServerConnection::new(self.config.clone(), tls, own)
            .expect("a config with an initial cipher suite");
        Box::new(Session {
            server: self,
            version,
            handshake: Some(Box::new(handshake)),
            space: Space::Initial,
            next: None,
        })
    }
}

struct Session {
    server: Arc<ServerTls>,
    version: u32,
    handshake: Option<Box<ServerConnection>>,
    space: Space,
    next: Option<Secrets>,
}

impl crypto::Session for Session {
    fn initial_keys(&self, dst_cid: &ConnectionId, _: Side) -> Keys {
        crypto::ServerConfig::initial_keys(&*self.server, self.version, dst_cid)
            .unwrap_or_else(|_| unreachable!("a session starts with a version that has keys"))
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(&self) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        None
    }

    fn is_handshaking(&self) -> bool {
        let handshake = self.handshake.as_ref();
        handshake.is_some_and(|handshake| handshake.is_handshaking())
    }

    fn read_handshake(&mut self, buf: &[u8]) -> Result<bool, TransportError> {
        let Some(handshake) = &mut self.handshake else {
            let code = TransportErrorCode::crypto(AlertDescription::UnexpectedMessage.into());
            return Err(failed(code, "a TLS message after the handshake".into()));
        };
        let read = handshake.read_hs_in_space(buf, self.space);
        read.map(|()| false).map_err(|error| {
            let code = match handshake.alert() {
                Some(alert) => TransportErrorCode::crypto(alert.into()),
                None => TransportErrorCode::PROTOCOL_VIOLATION,
            };
            failed(code, error.to_string())
        })
    }

    fn transport_parameters(&self) -> Result<Option<TransportParameters>, TransportError> {
        let handshake = self.handshake.as_ref();
        match handshake.and_then(|handshake| handshake.quic_transport_parameters()) {
            Some(mut params) => Ok(Some(TransportParameters::read(Side::Server, &mut params)?)),
            None => Ok(None),
        }
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        let handshake = self.handshake.as_mut()?;
        let written = buf.len();
        let keys = match handshake.write_hs(buf) {
            Some(KeyChange::Handshake { keys }) => {
                self.space = Space::Handshake;
                keys
            }
            Some(KeyChange::OneRtt { keys, next }) => {
                self.next = Some(next);
                keys
            }
            None => {
                if buf.len() == written && !handshake.is_handshaking() {
                    self.handshake = None;
                }
                return None;
            }
        };
        Some(Keys {
            header: KeyPair {
                local: Box::new(keys.local.header),
                remote: Box::new(keys.remote.header),
            },
            packet: pair(keys.local.packet, keys.remote.packet),
        })
    }

    fn next_1rtt_keys(&mut self) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let keys = self.next.as_mut()?.next_packet_keys();
        Some(pair(keys.local, keys.remote))
    }

    fn is_valid_retry(&self, _: &ConnectionId, _: &[u8], _: &[u8]) -> bool {
        false
    }

    fn export_keying_material(
        &self,
        _: &mut [u8],
        _: &[u8],
        _: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        Err(ExportKeyingMaterialError)
    }
}

type Key = Box<dyn rustls::quic::PacketKey>;

fn pair(local: Key, remote: Key) -> KeyPair<Box<dyn PacketKey>> {
    KeyPair {
        local: Box::new(local),
        remote: Box::new(remote),
    }
}

fn failed(code: TransportErrorCode, reason: String) -> TransportError {
    TransportError {
        code,
        frame: None,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plan::CertSource;
    use crate::tls;
    use crypto::ServerConfig as _;
    use rustls::quic::ClientConnection;

    fn client() -> ClientConnection {
        let mut config = (*tls::client_config(false)).clone();
        config.alpn_protocols = vec![b"h3".to_vec()];
        let name = "a.test".try_into().unwrap();
        ClientConnection::new(Arc::new(config), Version::V1, name, Vec::new()).unwrap()
    }

    fn config() -> Arc<rustls::ServerConfig> {
        let certs = [CertSource {
            cert: "a.crt".into(),
            key: "a.key".into(),
            names: ["a.test".into()].into(),
        }];
        let tickets = Arc::new(tls::TicketKeys::generate(3600));
        tls::quic_server_config(Arc::new(tls::load(&certs, None).0), tickets)
    }

    #[test]
    fn a_session_lets_go_of_its_tls_state_after_the_handshake() {
        let config = config();
        let server = Arc::new(ServerTls::new(config.clone()).unwrap());
        let unused = Arc::strong_count(&config);
        let params = TransportParameters::read(Side::Client, &mut &[][..]).unwrap();
        let mut session = server.start_session(1, &params);
        let mut client = client();
        let (mut flight, mut space) = (Vec::new(), Space::Initial);
        client.write_hs(&mut flight);
        session.read_handshake(&flight).unwrap();
        for next in [Space::Handshake, Space::ApplicationData] {
            flight.clear();
            assert!(session.write_handshake(&mut flight).is_some());
            client.read_hs_in_space(&flight, space).unwrap();
            space = next;
        }
        assert!(session.is_handshaking());
        assert!(Arc::strong_count(&config) > unused);

        flight.clear();
        while client.write_hs(&mut flight).is_some() {}
        session.read_handshake(&flight).unwrap();
        assert!(!session.is_handshaking());
        assert!(session.transport_parameters().unwrap().is_some());
        flight.clear();
        assert!(session.write_handshake(&mut flight).is_none());
        client.read_hs_in_space(&flight, space).unwrap();
        assert!(session.write_handshake(&mut flight).is_none());
        assert_eq!(Arc::strong_count(&config), unused);
        assert!(!session.is_handshaking());
        assert!(session.next_1rtt_keys().is_some());

        let refused = session.read_handshake(&[24, 0, 0, 1, 0]).unwrap_err();
        let unexpected_message = AlertDescription::UnexpectedMessage.into();
        assert_eq!(refused.code, TransportErrorCode::crypto(unexpected_message));
    }
}
