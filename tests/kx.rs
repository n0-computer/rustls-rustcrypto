use rustls::NamedGroup;
use rustls_rustcrypto::provider as rustcrypto_provider;

fn group(name: NamedGroup) -> &'static dyn rustls::crypto::SupportedKxGroup {
    let provider = rustcrypto_provider();
    *provider
        .kx_groups
        .iter()
        .find(|g| g.name() == name)
        .unwrap()
}

#[test]
fn x25519_rejects_all_zero_output() {
    let x25519 = group(NamedGroup::X25519);
    // The identity point gives an all-zero shared secret.
    assert!(x25519.start_and_complete(&[0; 32]).is_err());
    assert!(x25519.start().unwrap().complete(&[0; 32]).is_err());
}
