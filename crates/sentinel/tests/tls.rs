//! End-to-end TLS behaviour of the hub's gRPC listener and the daemon's
//! endpoint builder, using a throwaway CA generated with `rcgen`.
//!
//! The RPC itself is sent with a malformed API key, so it is rejected as
//! `Unauthenticated` before any database access: that status proves the
//! TLS handshake and HTTP/2 exchange worked, while a transport failure
//! surfaces as a different code.

use std::path::{Path, PathBuf};

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use sentinel::config::{DaemonConfig, DaemonTlsConfig, TlsConfig};
use sentinel::daemon::build_endpoint;
use sentinel::hub::grpc::IngestService;
use sentinel::hub::pb::MetricsRequest;
use sentinel::hub::pb::ingest_client::IngestClient;
use sentinel::hub::pb::ingest_server::IngestServer;
use sentinel::hub::run_hub::load_server_tls;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::Code;

struct Pki {
    ca_cert: PathBuf,
    server_cert: PathBuf,
    server_key: PathBuf,
}

fn write_pki(dir: &Path) -> Pki {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca = ca_params.self_signed(&ca_key).unwrap();

    let server_key = KeyPair::generate().unwrap();
    let server_params = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    let server = server_params.signed_by(&server_key, &ca, &ca_key).unwrap();

    let pki = Pki {
        ca_cert: dir.join("ca.pem"),
        server_cert: dir.join("server.pem"),
        server_key: dir.join("server.key"),
    };
    std::fs::write(&pki.ca_cert, ca.pem()).unwrap();
    std::fs::write(&pki.server_cert, server.pem()).unwrap();
    std::fs::write(&pki.server_key, server_key.serialize_pem()).unwrap();
    pki
}

/// Starts the real ingest service with TLS on an ephemeral port.
async fn start_tls_hub(pki: &Pki) -> (u16, CancellationToken) {
    let tls = load_server_tls(&TlsConfig {
        enabled: true,
        cert: pki.server_cert.clone(),
        key: pki.server_key.clone(),
    })
    .unwrap()
    .expect("tls enabled");

    let pool = sqlx::PgPool::connect_lazy("postgresql://test:test@localhost/none").unwrap();
    let service = IngestServer::new(IngestService::new(pool));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cancel = CancellationToken::new();
    let shutdown = cancel.clone();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(service)
            .serve_with_incoming_shutdown(TcpListenerStream::new(listener), shutdown.cancelled())
            .await
            .unwrap();
    });
    (port, cancel)
}

// tonic::Status is the client API's error type (same allow as HubClient).
#[allow(unknown_lints, clippy::result_large_err)]
async fn probe(daemon: &DaemonConfig) -> Result<(), tonic::Status> {
    let channel = build_endpoint(daemon).expect("endpoint").connect_lazy();
    let mut client = IngestClient::new(channel);
    let mut request = tonic::Request::new(MetricsRequest { point: None });
    request
        .metadata_mut()
        .insert("x-api-key", "snt_malformed".parse().unwrap());
    client.send_metrics(request).await.map(|_| ())
}

fn daemon(addr: String, tls: DaemonTlsConfig) -> DaemonConfig {
    DaemonConfig {
        hub_addr: addr,
        tls,
        connect_timeout_secs: 3,
        ..DaemonConfig::default()
    }
}

#[tokio::test]
async fn tls_client_with_matching_ca_completes_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let pki = write_pki(dir.path());
    let (port, cancel) = start_tls_hub(&pki).await;

    let config = daemon(
        format!("https://localhost:{port}"),
        DaemonTlsConfig {
            ca_cert: Some(pki.ca_cert.clone()),
            ..DaemonTlsConfig::default()
        },
    );
    let status = probe(&config).await.unwrap_err();
    assert_eq!(status.code(), Code::Unauthenticated, "{status}");
    cancel.cancel();
}

#[tokio::test]
async fn tls_client_without_ca_rejects_untrusted_hub() {
    let dir = tempfile::tempdir().unwrap();
    let pki = write_pki(dir.path());
    let (port, cancel) = start_tls_hub(&pki).await;

    let config = daemon(
        format!("https://localhost:{port}"),
        DaemonTlsConfig::default(),
    );
    let status = probe(&config).await.unwrap_err();
    assert_ne!(status.code(), Code::Unauthenticated, "{status}");
    cancel.cancel();
}

#[tokio::test]
async fn tls_client_with_wrong_server_name_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let pki = write_pki(dir.path());
    let (port, cancel) = start_tls_hub(&pki).await;

    let config = daemon(
        format!("https://localhost:{port}"),
        DaemonTlsConfig {
            ca_cert: Some(pki.ca_cert.clone()),
            server_name: Some("other.example.com".into()),
            ..DaemonTlsConfig::default()
        },
    );
    let status = probe(&config).await.unwrap_err();
    assert_ne!(status.code(), Code::Unauthenticated, "{status}");
    cancel.cancel();
}

#[tokio::test]
async fn plaintext_client_cannot_talk_to_tls_hub() {
    let dir = tempfile::tempdir().unwrap();
    let pki = write_pki(dir.path());
    let (port, cancel) = start_tls_hub(&pki).await;

    let config = daemon(format!("127.0.0.1:{port}"), DaemonTlsConfig::default());
    let status = probe(&config).await.unwrap_err();
    assert_ne!(status.code(), Code::Unauthenticated, "{status}");
    cancel.cancel();
}

#[test]
fn build_endpoint_refuses_plaintext_to_public_hub() {
    let config = daemon("203.0.113.10:50051".into(), DaemonTlsConfig::default());
    let err = build_endpoint(&config).unwrap_err();
    assert!(err.to_string().contains("plaintext"), "{err}");
}

#[test]
fn load_server_tls_rejects_non_pem_and_missing_files() {
    let dir = tempfile::tempdir().unwrap();
    let bogus = dir.path().join("bogus.pem");
    std::fs::write(&bogus, "not a pem").unwrap();
    let err = load_server_tls(&TlsConfig {
        enabled: true,
        cert: bogus.clone(),
        key: bogus,
    })
    .unwrap_err();
    assert!(err.to_string().contains("not PEM"), "{err}");

    let err = load_server_tls(&TlsConfig {
        enabled: true,
        cert: dir.path().join("missing.pem"),
        key: dir.path().join("missing.key"),
    })
    .unwrap_err();
    assert!(err.to_string().contains("failed to read"), "{err}");

    assert!(load_server_tls(&TlsConfig::default()).unwrap().is_none());
}
