use greeter_proto::greeter::v1::{Greeting, HealthResponse};

#[test]
fn constructs_generated_proto_messages() {
    let health = HealthResponse {
        status: "ok".to_string(),
        backend: "axum".to_string(),
        language: "rust".to_string(),
    };
    assert_eq!(health.status, "ok");

    let greeting = Greeting {
        message: "Hello, Protobuf!".to_string(),
        backend: "axum".to_string(),
        source: "proto/greeter/v1".to_string(),
        name_length: 8,
    };
    assert_eq!(greeting.name_length, 8);
}
