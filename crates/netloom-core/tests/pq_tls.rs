//! Handshake real contra un servidor que solo acepta el intercambio post-cuántico.
//!
//! `openssl s_server -accept 4433 -groups X25519MLKEM768 -www ...` y luego
//! `NETLOOM_PQ_URL=https://host:4433 cargo test -p netloom-core --test pq_tls -- --ignored`.

#[tokio::test]
#[ignore = "necesita un servidor TLS solo-ML-KEM en NETLOOM_PQ_URL"]
async fn handshakes_with_a_server_that_only_accepts_ml_kem() {
    let url = std::env::var("NETLOOM_PQ_URL").expect("NETLOOM_PQ_URL");
    // Modo con pin (proveedor propio) y modos de reqwest (proveedor del proceso).
    let fp = netloom_core::api::probe_fingerprint(&url).await.expect("handshake con pin");
    assert!(fp.chars().filter(char::is_ascii_hexdigit).count() == 64, "huella: {fp}");
    let p = netloom_core::profile::Profile {
        tls: netloom_core::profile::TlsMode::Insecure,
        ..netloom_core::profile::Profile::new("x", &url, "u").validated().unwrap()
    };
    use netloom_core::api::ControlPlane;
    let cp = netloom_core::api::HttpControlPlane::new(&p).unwrap();
    // s_server -www responde HTML: un error de servidor/formato prueba que el handshake salió.
    if let Err(e) = cp.client_settings().await {
        let kind = format!("{:?}", e.kind);
        assert!(kind != "Tls" && kind != "Network", "falló el handshake de reqwest: {e}");
    }
}
