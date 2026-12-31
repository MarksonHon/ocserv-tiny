//! The XML login exchange used by AnyConnect and OpenConnect.

use quick_xml::events::Event;
use quick_xml::reader::Reader;
use zeroize::Zeroizing;

pub struct Credentials {
    pub username: String,
    pub password: Zeroizing<String>,
}

pub fn login_form() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="auth-request">
<version who="sg">0.1(1)</version>
<auth id="main">
<message>Please enter your username and password.</message>
<form method="post" action="/auth">
<input type="text" name="username" label="Username:" />
<input type="password" name="password" label="Password:" />
</form>
</auth>
</config-auth>
"#
    .into()
}

pub fn success() -> String {
    r#"<?xml version="1.0" encoding="UTF-8"?>
<config-auth client="vpn" type="complete">
<version who="sg">0.1(1)</version>
<auth id="success">
<title>SSL VPN Service</title>
</auth>
</config-auth>
"#
    .into()
}

/// Extracts credentials from an XML reply or an urlencoded form, if present.
pub fn credentials(body: &[u8]) -> Option<Credentials> {
    let text = std::str::from_utf8(body).ok()?;
    let (username, password) = if text.trim_start().starts_with('<') {
        from_xml(text)?
    } else {
        from_form(text)
    };
    Some(Credentials {
        username: username?,
        password: Zeroizing::new(password?),
    })
}

type Fields = (Option<String>, Option<String>);

fn from_xml(text: &str) -> Option<Fields> {
    let mut reader = Reader::from_str(text);
    let mut path: Vec<String> = Vec::new();
    let mut fields: Fields = (None, None);
    loop {
        let piece = match reader.read_event().ok()? {
            Event::Start(start) => {
                path.push(start.name().as_ref().to_string());
                if path.len() > 8 {
                    return None;
                }
                // Make sure an empty element yields an empty string.
                String::new()
            }
            Event::End(_) => {
                path.pop();
                continue;
            }
            Event::Text(t) => t.to_string(),
            Event::CData(t) => t.to_string(),
            Event::GeneralRef(entity) => match entity.resolve_char_ref().ok()? {
                Some(c) => c.to_string(),
                None => quick_xml::escape::resolve_predefined_entity(&entity)?.to_string(),
            },
            Event::Eof => return Some(fields),
            _ => continue,
        };
        let [.., parent, name] = path.as_slice() else {
            continue;
        };
        if parent != "auth" {
            continue;
        }
        match name.as_str() {
            "username" => fields.0.get_or_insert_default().push_str(&piece),
            "password" => fields.1.get_or_insert_default().push_str(&piece),
            _ => {}
        }
    }
}

fn percent_decode(value: &str) -> Option<String> {
    let mut bytes = value.bytes();
    let mut out = Vec::with_capacity(value.len());
    while let Some(byte) = bytes.next() {
        out.push(match byte {
            b'+' => b' ',
            b'%' => {
                let high = char::from(bytes.next()?).to_digit(16)?;
                let low = char::from(bytes.next()?).to_digit(16)?;
                (high * 16 + low) as u8
            }
            other => other,
        });
    }
    String::from_utf8(out).ok()
}

fn from_form(text: &str) -> Fields {
    let mut fields: Fields = (None, None);
    for (name, value) in text.trim_end().split('&').filter_map(|p| p.split_once('=')) {
        match name {
            "username" => fields.0 = percent_decode(value),
            "password" => fields.1 = percent_decode(value),
            _ => {}
        }
    }
    fields
}

#[cfg(test)]
mod tests {
    use super::credentials;

    fn pair(body: &str) -> Option<(String, String)> {
        credentials(body.as_bytes()).map(|c| (c.username, c.password.to_string()))
    }

    #[test]
    fn decodes_entities_and_form_encoding() {
        let xml = "<?xml version=\"1.0\"?><config-auth type=\"auth-reply\"><auth>\
                   <username>bob</username><password> a&amp;b&lt;c&#33; </password>\
                   </auth></config-auth>";
        assert_eq!(pair(xml), Some(("bob".into(), " a&b<c! ".into())));
        assert_eq!(
            pair("username=bob&password=a%26b+c"),
            Some(("bob".into(), "a&b c".into()))
        );
        assert_eq!(pair("<config-auth type=\"init\"></config-auth>"), None);
    }
}
