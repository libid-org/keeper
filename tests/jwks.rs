//! The notarized session's layout and the request each issuer's roots
//! contract pins.

use keeper::jwks::{
    layout,
    Issuer,
};
use libid_transcript::ceremony::Layout;

/// The contract's coverage rule on a layout.
trait Tiles {
    /// Reveals and commitments account for every byte of the direction
    /// exactly, no gap and no overlap.
    fn assert_tiles(&self, length: usize);
}

impl Tiles for Layout {
    fn assert_tiles(&self, length: usize) {
        let mut spans: Vec<_> = self
            .reveal
            .iter()
            .chain(self.commit.iter())
            .cloned()
            .collect();
        spans.sort_by_key(|range| range.start);
        let mut at = 0;
        for range in spans {
            assert_eq!(range.start, at, "gap or overlap before {}", range.start);
            at = range.end;
        }
        assert_eq!(at, length, "the spans do not reach the transcript end");
    }
}

#[test]
fn reveals_both_directions_whole_and_commits_nothing() {
    let sent = b"GET /oauth2/v3/certs HTTP/1.1\r\nhost: www.googleapis.com\r\n\r\n";
    let recv = b"HTTP/1.1 200 OK\r\n\r\n{\"keys\":[]}";
    let (s, r) = layout(sent, recv).unwrap();

    assert_eq!(s.reveal.len(), 1, "one range, not several to cut between");
    assert_eq!(s.reveal[0], 0..sent.len());
    assert_eq!(r.reveal.len(), 1, "one range, not several to cut between");
    assert_eq!(r.reveal[0], 0..recv.len());
    assert!(s.commit.is_empty(), "a commitment would hide request bytes");
    assert!(
        r.commit.is_empty(),
        "a commitment would hide response bytes"
    );
    s.assert_tiles(sent.len());
    r.assert_tiles(recv.len());
}

/// An encoded reply, as Telegram sends some even unasked. The contract
/// refuses it, so the notary must not sign.
#[test]
fn an_encoded_reply_is_not_laid_out() {
    let sent = b"GET /.well-known/jwks.json HTTP/1.1\r\nhost: oauth.telegram.org\r\n\r\n";
    for header in ["Content-Encoding: gzip", "content-encoding: identity"] {
        let recv = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n{header}\r\n\r\n\x1f\u{8b}.."
        );
        assert!(layout(sent, recv.as_bytes()).is_none(), "{header}");
    }
}

/// Only the head counts: a body that mentions the header is plain.
#[test]
fn a_body_naming_the_header_is_still_laid_out() {
    let recv = b"HTTP/1.1 200 OK\r\n\r\n\ncontent-encoding: gzip";
    assert!(layout(b"GET / HTTP/1.1\r\n\r\n", recv).is_some());
}

/// The contracts' `CeremonyProfile` constants, written out: the request
/// line and the host each roots contract pins.
#[test]
fn each_issuer_requests_what_its_contract_pins() {
    let pinned = [
        (
            Issuer::Google,
            "www.googleapis.com",
            "GET /oauth2/v3/certs HTTP/1.1\r\n",
        ),
        (
            Issuer::Telegram,
            "oauth.telegram.org",
            "GET /.well-known/jwks.json HTTP/1.1\r\n",
        ),
    ];
    for (issuer, host, line) in pinned {
        assert_eq!(issuer.host(), host);
        assert_eq!(format!("GET {} HTTP/1.1\r\n", issuer.path()), line);
    }
}

#[test]
fn the_request_names_the_host_the_path_and_the_four_headers() {
    for issuer in Issuer::ALL {
        let request = issuer.request("libid-keeper/test").unwrap();
        assert_eq!(request.method(), "GET");
        assert_eq!(request.uri().host(), Some(issuer.host()));
        assert_eq!(request.uri().path(), issuer.path());
        let headers: Vec<(&str, &[u8])> = request
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str(), value.as_bytes()))
            .collect();
        let expected: Vec<(&str, &[u8])> = vec![
            ("host", issuer.host().as_bytes()),
            ("connection", b"close"),
            ("accept", b"application/json"),
            ("user-agent", b"libid-keeper/test"),
        ];
        assert_eq!(headers, expected);
    }
}

/// The poll and the notarized session must read ONE endpoint, or the
/// verdicts describe one key set and the record attests another. The
/// poll fetches `Issuer::url`; this is what the session requests.
#[test]
fn the_request_targets_the_url_the_poll_reads() {
    for issuer in Issuer::ALL {
        let request = issuer.request("libid-keeper/test").unwrap();
        assert_eq!(request.uri().to_string(), issuer.url());
    }
}
