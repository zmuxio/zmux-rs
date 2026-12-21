//! The same credential contract on each kind of leased connection.

use std::{io, sync::Arc, time::Duration};
use zmux::{CarrierCredential, CarrierInfo, DialRequest, PipeIo};

#[derive(Debug)]
struct Refuse(&'static str);

impl CarrierCredential for Refuse {
    fn prefix(&self, _: &CarrierInfo) -> io::Result<Vec<u8>> {
        Err(io::Error::other(self.0))
    }

    fn header(&self, _: &CarrierInfo) -> io::Result<(String, String)> {
        Err(io::Error::other(self.0))
    }
}

pub(super) fn configured() -> Arc<dyn CarrierCredential> {
    Arc::new(Refuse("configured"))
}

/// Refuse more openings than the stream limit, then use the same connection.
pub(super) async fn exercise(
    configured: bool,
    open: impl AsyncFn(DialRequest) -> io::Result<PipeIo>,
) -> PipeIo {
    tokio::time::timeout(Duration::from_secs(10), async {
        let debug = format!("{:?}", DialRequest::bidi());
        let operation = zmux::OpenRequest::bootstrap(
            zmux::AttemptId(1),
            std::time::Instant::now() + Duration::from_secs(10),
            Some(Arc::new(Refuse("operation"))),
        );
        let mut request = DialRequest::from(&operation);
        let expected = if configured {
            "configured"
        } else {
            "operation"
        };
        assert_eq!(
            open(request.clone()).await.unwrap_err().to_string(),
            expected
        );
        request.credential = Some(Arc::new(Refuse("explicit")));
        assert_eq!(format!("{request:?}"), debug);
        for _ in 0..200 {
            assert_eq!(
                open(request.clone()).await.unwrap_err().to_string(),
                "explicit"
            );
        }
        request.credential = None;
        assert_eq!(open(request).await.unwrap_err().to_string(), expected);
        let mut clean = DialRequest::bidi();
        if configured {
            clean.credential = Some(Arc::new(Empty));
        }
        open(clean).await.unwrap()
    })
    .await
    .expect("credential failures exhausted request slots")
}

#[derive(Debug)]
struct Empty;
impl CarrierCredential for Empty {
    fn prefix(&self, _: &CarrierInfo) -> io::Result<Vec<u8>> {
        Ok(Vec::new())
    }

    fn header(&self, _: &CarrierInfo) -> io::Result<(String, String)> {
        unreachable!("duplex carriers use a prefix")
    }
}
