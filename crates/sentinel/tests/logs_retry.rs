//! The daemon's log sink against a stub hub on loopback: a batch the hub
//! refuses for good is dropped (retrying it could only spend the request
//! budget), while a transient failure is reported so it is retried.

use std::sync::Arc;

use sentinel::config::DaemonConfig;
use sentinel::daemon::HubClient;
use sentinel::daemon::logs::{AgentServiceResolver, GrpcSink};
use sentinel::db::models::InsertLogEntry;
use sentinel::hub::pb::ingest_server::{Ingest, IngestServer};
use sentinel::hub::pb::{Ack, LogsRequest, MetricsRequest, TelemetryRequest};
use sentinel::log_scanner::scanner::LogSink;
use tokio_util::sync::CancellationToken;
use tonic::{Request, Response, Status};

/// Answers every `SendLogs` with the same status.
struct StubHub {
    reply: Status,
}

#[tonic::async_trait]
impl Ingest for StubHub {
    async fn send_metrics(
        &self,
        _request: Request<MetricsRequest>,
    ) -> Result<Response<Ack>, Status> {
        Err(Status::unimplemented("not used by this test"))
    }

    async fn send_logs(&self, _request: Request<LogsRequest>) -> Result<Response<Ack>, Status> {
        Err(self.reply.clone())
    }

    async fn send_telemetry(
        &self,
        _request: Request<TelemetryRequest>,
    ) -> Result<Response<Ack>, Status> {
        Err(Status::unimplemented("not used by this test"))
    }
}

/// Serves the stub on an ephemeral loopback port.
async fn stub_hub(reply: Status) -> u16 {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("loopback listener");
    let port = listener.local_addr().expect("bound address").port();
    let server = tonic::transport::Server::builder()
        .add_service(IngestServer::new(StubHub { reply }))
        .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener));
    tokio::spawn(async move {
        if let Err(e) = server.await {
            eprintln!("stub hub stopped: {e}");
        }
    });
    port
}

async fn sink_talking_to(reply: Status) -> GrpcSink {
    let daemon = DaemonConfig {
        hub_addr: format!("127.0.0.1:{}", stub_hub(reply).await),
        api_key: "snt_a1b2c3d4_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx".into(),
        ..DaemonConfig::default()
    };
    let client = HubClient::connect(&daemon, &CancellationToken::new())
        .await
        .expect("the stub hub accepts loopback connections");
    GrpcSink::new(client, Arc::new(AgentServiceResolver::new()))
}

fn entry() -> InsertLogEntry {
    InsertLogEntry {
        service_id: None,
        timestamp: chrono::Utc::now(),
        level: "info".to_string(),
        message: "GET / 200".to_string(),
        raw_line: None,
        client_ip: None,
        request_path: None,
        status_code: None,
        response_time_ms: None,
        is_noise: false,
        noise_reason: None,
        threat_level: "none".to_string(),
        threat_categories: vec![],
        source_host: None,
    }
}

#[tokio::test]
async fn test_log_sink_drops_a_batch_the_hub_refuses_for_good() {
    for refused in [
        Status::invalid_argument("batch exceeds 1000 lines"),
        Status::permission_denied("key lacks ingest:logs"),
    ] {
        let sink = sink_talking_to(refused).await;
        let entries = [entry(), entry()];
        assert_eq!(sink.insert_batch(&entries).await.unwrap(), 0);
    }
}

#[tokio::test]
async fn test_log_sink_reports_a_transient_failure_so_it_is_retried() {
    for later in [
        Status::unavailable("away"),
        Status::resource_exhausted("budget"),
    ] {
        let sink = sink_talking_to(later).await;
        let entries = [entry()];
        assert!(sink.insert_batch(&entries).await.is_err());
    }
}
