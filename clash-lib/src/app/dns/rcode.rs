use async_trait::async_trait;
use hickory_proto::op::{Message, ResponseCode};

use super::{Client, DnsError, helper::build_dns_response_message};

/// Answers every query with the same response code and no records.
#[derive(Debug)]
pub struct RcodeClient(pub ResponseCode);

#[async_trait]
impl Client for RcodeClient {
    fn id(&self) -> String {
        format!("RCode#{:?}", self.0)
    }

    async fn exchange(&self, msg: &Message) -> Result<Message, DnsError> {
        let mut reply = build_dns_response_message(msg, true);
        reply.metadata.response_code = self.0;
        Ok(reply)
    }
}
