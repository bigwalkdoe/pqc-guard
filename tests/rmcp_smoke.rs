use rmcp::{
    handler::server::wrapper::Parameters, schemars::JsonSchema, tool, tool_handler, tool_router,
    ServerHandler,
};

#[derive(Debug, serde::Deserialize, JsonSchema)]
struct EchoParams {
    value: String,
}

#[derive(Clone)]
struct SmokeServer;

#[tool_router]
impl SmokeServer {
    #[tool(description = "echo")]
    fn echo(&self, Parameters(p): Parameters<EchoParams>) -> String {
        p.value
    }
}

#[tool_handler(name = "smoke", version = "0.0.0")]
impl ServerHandler for SmokeServer {}

#[test]
fn rmcp_312_macros_compile() {
    let _ = SmokeServer;
}
