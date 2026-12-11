//! Full TLS 1.3 handshakes with X25519MLKEM768, against rustls' aws-lc-rs provider.
#![cfg(all(feature = "ml-kem", feature = "p256"))]

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{
    ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig, ServerConnection,
};

fn rustcrypto() -> CryptoProvider {
    rustls_rustcrypto::provider()
}

/// aws-lc-rs with X25519MLKEM768 first, as rustls prefers it.
fn aws_lc_rs() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768,
        rustls::crypto::aws_lc_rs::kx_group::X25519,
    ];
    provider
}

fn aws_lc_rs_classical() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519];
    provider
}

/// Runs a handshake in memory and returns the group each side negotiated.
fn handshake(client: CryptoProvider, server: CryptoProvider) -> (NamedGroup, NamedGroup) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));
    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone()).unwrap();

    let server_config = ServerConfig::builder_with_provider(Arc::new(server))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    let client_config = ClientConfig::builder_with_provider(Arc::new(client))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

    let mut client =
        ClientConnection::new(Arc::new(client_config), "localhost".try_into().unwrap()).unwrap();
    let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();
    while client.is_handshaking() || server.is_handshaking() {
        let mut buf = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut buf).unwrap();
        }
        server.read_tls(&mut buf.as_slice()).unwrap();
        server.process_new_packets().unwrap();

        let mut buf = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut buf).unwrap();
        }
        client.read_tls(&mut buf.as_slice()).unwrap();
        client.process_new_packets().unwrap();
    }
    (
        client.negotiated_key_exchange_group().unwrap().name(),
        server.negotiated_key_exchange_group().unwrap().name(),
    )
}

const HYBRID: (NamedGroup, NamedGroup) = (NamedGroup::X25519MLKEM768, NamedGroup::X25519MLKEM768);
const CLASSICAL: (NamedGroup, NamedGroup) = (NamedGroup::X25519, NamedGroup::X25519);

#[test]
fn rustcrypto_both_sides() {
    assert_eq!(handshake(rustcrypto(), rustcrypto()), HYBRID);
}

#[test]
fn rustcrypto_client_aws_lc_rs_server() {
    assert_eq!(handshake(rustcrypto(), aws_lc_rs()), HYBRID);
}

#[test]
fn aws_lc_rs_client_rustcrypto_server() {
    assert_eq!(handshake(aws_lc_rs(), rustcrypto()), HYBRID);
}

#[test]
fn falls_back_to_x25519_with_a_classical_server() {
    assert_eq!(handshake(rustcrypto(), aws_lc_rs_classical()), CLASSICAL);
}

#[test]
fn falls_back_to_x25519_with_a_classical_client() {
    assert_eq!(handshake(aws_lc_rs_classical(), rustcrypto()), CLASSICAL);
}
