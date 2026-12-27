//! What a release shows: nothing of a part that is switched off (cases 59 and 60).
use crate::Case;
use crate::cdp::Out;
use crate::page::Page;
use sv_ui::parts::{ALL, Part, released};

pub const CASES: &[Case] = &[
    ("parts-gone", |run| run.page("parts-gone", gone)),
    ("parts-links", |run| run.page("parts-links", links)),
];

/// An address of each part. The samples have none: they are a section of the panel of a secret.
fn address(p: Part) -> Option<&'static str> {
    Some(match p {
        Part::Rotation => "#/rotation",
        Part::Readiness => "#/readiness",
        Part::Microsoft => "#/settings/microsoft",
        Part::Network => "#/settings/network",
        Part::Clock => "#/settings/ntp",
        Part::Firewall => "#/settings/firewall",
        Part::Certificate => "#/settings/tls",
        Part::Services
        | Part::Samples
        | Part::Update
        | Part::Backup
        | Part::Restore
        | Part::Rekey => return None,
    })
}

/// Sections without an address of their own: the page and a text of the section.
fn section(p: Part) -> Option<(&'static str, &'static str)> {
    Some(match p {
        Part::Samples => ("#/secrets/s-1", "Dùng trong mã"),
        Part::Update => ("#/system", "Cập nhật"),
        Part::Backup => ("#/system", "Sao lưu ngay"),
        Part::Restore => ("#/system", "Khôi phục từ bản sao lưu"),
        Part::Rekey => ("#/system", "Tạo mảnh mới"),
        Part::Rotation => ("#/secrets/s-1", "Xoay vòng"),
        _ => return None,
    })
}

fn gone(p: &mut Page) -> Out {
    p.open("/?parts=release#/not-there")?;
    let said = p.sees("Không tìm thấy trang");
    p.ok("an unknown address says so", said);
    p.audit("missing")?;
    for part in ALL {
        if let Some(to) = address(part) {
            p.go("#/")?;
            p.until(|p| Ok(!p.has("Không tìm thấy trang")?));
            p.go(to)?;
            p.until(|p| p.rest().map(|()| true));
            let missing = p.has("Không tìm thấy trang")?;
            p.ok(
                &format!("{to} fits the list of parts"),
                missing != released(part),
            );
        }
        if let Some((page, text)) = section(part) {
            p.go(page)?;
            p.until(|p| p.rest().map(|()| true));
            let there = p.has(text)?;
            p.ok(
                &format!("{part:?} on {page} fits the list of parts"),
                there == released(part),
            );
        }
    }
    Ok(())
}

/// Follows every link inside the pages, from the overview on. None may lead to a page that is not there, and no page may try a
/// call that the release does not have: that would be an error in the console, which `close` reports.
fn links(p: &mut Page) -> Out {
    const HERE: &str = "[...document.querySelectorAll('a[href^=\"#/\"]')].map(a => a.getAttribute('href')).join('\\n')";
    p.open("/?parts=release#/")?;
    let mut open = vec!["#/".to_owned(), "#/system".to_owned()];
    let mut seen: Vec<String> = vec![];
    while let Some(to) = open.pop() {
        if seen.contains(&to) || seen.len() > 80 {
            continue;
        }
        p.go(&to)?;
        p.rest()?;
        let missing = p.has("Không tìm thấy trang")?;
        p.ok(&format!("{to} is a page"), !missing);
        open.extend(p.eval_text(HERE)?.lines().map(str::to_owned));
        seen.push(to);
    }
    p.ok("went through the menu and the secrets", seen.len() > 15);
    Ok(())
}
