//! Coarse user-agent classes: a browser family, an OS family, a bot flag.
//!
//! The daemon reads the `User-Agent` header only to call [`classify`]; the
//! string itself is never stored, logged or forwarded. Only the two family
//! names leave the daemon, so the UA adds nothing to fingerprinting.

/// What is kept of a user agent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UaClass {
    pub browser: &'static str,
    pub os: &'static str,
    pub is_bot: bool,
}

/// Longest browser or OS family name accepted from a relay. Every name
/// [`classify`] returns is shorter (`chromeos` is the longest).
pub const MAX_FAMILY_LEN: usize = 16;

/// A browser or OS family: 1..=[`MAX_FAMILY_LEN`] lowercase ASCII letters,
/// the shape of every name [`classify`] returns.
#[must_use]
pub fn is_valid_family(family: &str) -> bool {
    !family.is_empty()
        && family.len() <= MAX_FAMILY_LEN
        && family.bytes().all(|b| b.is_ascii_lowercase())
}

/// Lowercase substrings that mark automated clients (crawlers, link
/// previews, headless browsers, audit tools, HTTP libraries).
const BOT_MARKERS: &[&str] = &[
    "bot",
    "crawl",
    "spider",
    "slurp",
    "headless",
    "lighthouse",
    "pagespeed",
    "ptst",
    "preview",
    "facebookexternalhit",
    "phantomjs",
    "selenium",
    "puppeteer",
    "playwright",
    "curl/",
    "wget/",
    "python",
    "go-http-client",
    "java/",
    "okhttp",
    "axios",
    "node-fetch",
    "undici",
    "libwww",
    "httpclient",
    "scrapy",
    "postman",
    "insomnia",
    "httpie",
];

/// Classifies a `User-Agent` value. A missing or non-`Mozilla/` UA counts
/// as a bot: every browser that can run a web app sends one.
#[must_use]
pub fn classify(ua: Option<&str>) -> UaClass {
    let ua = ua.unwrap_or("").to_ascii_lowercase();
    let is_bot = !ua.starts_with("mozilla/") || BOT_MARKERS.iter().any(|m| ua.contains(m));
    UaClass {
        browser: browser(&ua),
        os: os(&ua),
        is_bot,
    }
}

fn browser(ua: &str) -> &'static str {
    let has = |s: &str| ua.contains(s);
    if has("edg/") || has("edge/") || has("edga/") || has("edgios/") {
        "edge"
    } else if has("opr/") || has("opera") {
        "opera"
    } else if has("samsungbrowser") {
        "samsung"
    } else if has("firefox/") || has("fxios/") {
        "firefox"
    } else if has("crios/") || has("chrome/") || has("chromium/") {
        "chrome"
    } else if has("safari/") && has("version/") {
        "safari"
    } else {
        "other"
    }
}

fn os(ua: &str) -> &'static str {
    let has = |s: &str| ua.contains(s);
    if has("xbox") {
        "xbox"
    } else if has("windows") {
        "windows"
    } else if has("iphone") || has("ipad") || has("ipod") {
        "ios"
    } else if has("android") {
        "android"
    } else if has("cros") {
        "chromeos"
    } else if has("macintosh") || has("mac os x") {
        "macos"
    } else if has("linux") {
        "linux"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rstest::rstest;

    #[rstest]
    #[case(
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15",
        "safari",
        "macos"
    )]
    #[case(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        "chrome",
        "windows"
    )]
    #[case(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0",
        "edge",
        "windows"
    )]
    #[case(
        "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
        "firefox",
        "linux"
    )]
    #[case(
        "Mozilla/5.0 (iPhone; CPU iPhone OS 26_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 Instagram 400.0",
        "other",
        "ios"
    )]
    #[case(
        "Mozilla/5.0 (Linux; Android 15; SM-S921B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36",
        "samsung",
        "android"
    )]
    #[case(
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; Xbox; Xbox Series X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36 Edge/44.18363.8131",
        "edge",
        "xbox"
    )]
    fn test_classify_names_common_browsers(
        #[case] ua: &str,
        #[case] browser: &str,
        #[case] os: &str,
    ) {
        let class = classify(Some(ua));
        assert_eq!(
            (class.browser, class.os, class.is_bot),
            (browser, os, false)
        );
    }

    #[rstest]
    #[case("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)")]
    #[case(
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/143.0.0.0 Safari/537.36"
    )]
    #[case("facebookexternalhit/1.1")]
    #[case("curl/8.7.1")]
    #[case("python-requests/2.32")]
    #[case("")]
    fn test_classify_flags_bots_and_tools(#[case] ua: &str) {
        assert!(classify(Some(ua)).is_bot, "{ua}");
    }

    #[test]
    fn test_classify_missing_ua_is_bot() {
        assert!(classify(None).is_bot);
    }

    #[test]
    fn test_every_family_name_is_valid() {
        let uas = [
            "edg/",
            "opr/",
            "samsungbrowser",
            "firefox/",
            "chrome/",
            "safari/ version/",
            "",
            "xbox",
            "windows",
            "iphone",
            "android",
            "cros",
            "macintosh",
            "linux",
        ];
        for ua in uas {
            let class = classify(Some(&format!("mozilla/5.0 {ua}")));
            assert!(is_valid_family(class.browser), "{}", class.browser);
            assert!(is_valid_family(class.os), "{}", class.os);
        }
        assert!(!is_valid_family(""));
        assert!(!is_valid_family("Chrome"));
        assert!(!is_valid_family("chrome2"));
        assert!(!is_valid_family(&"a".repeat(MAX_FAMILY_LEN + 1)));
    }
}
