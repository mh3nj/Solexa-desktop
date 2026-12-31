use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeKind {
    Dark,
    Light,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Theme {
    pub id: String,
    pub name: String,
    pub kind: ThemeKind,
    pub builtin: bool,
    pub source: String,
    pub bg: String,
    pub panel: String,
    pub line: String,
    pub ink: String,
    pub muted: String,
    pub accent: String,
    pub ok: String,
    pub danger: String,
}

pub const SOLEXA_GRAPHITE: (
    &str,
    &str,
    ThemeKind,
    &str,
    &str,
    &str,
    &str,
    &str,
    &str,
    &str,
    &str,
) = (
    "solexa-graphite",
    "SOLEXA Graphite",
    ThemeKind::Dark,
    "#12151b",
    "#1a1f28",
    "#2a3140",
    "#e7e9ee",
    "#8a93a6",
    "#e3a857",
    "#4fd1c5",
    "#e1616b",
);

const MH3NJ_DATA: &[(
    &str,
    &str,
    ThemeKind,
    &str,
    &str,
    &str,
    &str,
    &str,
    &str,
    &str,
    &str,
)] = &[
    (
        "anar-dark",
        "Anar Dark",
        ThemeKind::Dark,
        "#43262b",
        "#3d2227",
        "#1d1113",
        "#f2e8e9",
        "#cfc1c3",
        "#ef8093",
        "#6ed9b9",
        "#ea9485",
    ),
    (
        "baran-dark",
        "Baran Dark",
        ThemeKind::Dark,
        "#2e343b",
        "#292f36",
        "#14171a",
        "#eaedef",
        "#c4c8cb",
        "#8bbde4",
        "#7acda1",
        "#df9096",
    ),
    (
        "ember-dark",
        "Ember Dark",
        ThemeKind::Dark,
        "#372c27",
        "#332924",
        "#1d1714",
        "#f2ebe8",
        "#cdc5c1",
        "#d38a73",
        "#6ecf98",
        "#e38f82",
    ),
    (
        "firouzeh-dark",
        "Firouzeh Dark",
        ThemeKind::Dark,
        "#284141",
        "#243b3b",
        "#111d1d",
        "#e8f2f2",
        "#c2cfcf",
        "#ef9180",
        "#71d6a4",
        "#e8878c",
    ),
    (
        "harbor-dark",
        "Harbor Dark",
        ThemeKind::Dark,
        "#28323a",
        "#252f36",
        "#14191d",
        "#e8eef2",
        "#c2c8cd",
        "#7fb9d2",
        "#6ecf9b",
        "#e38882",
    ),
    (
        "heather-dark",
        "Heather Dark",
        ThemeKind::Dark,
        "#352836",
        "#312531",
        "#19131a",
        "#f1e8f2",
        "#cbc2cc",
        "#c28bd0",
        "#6ecf94",
        "#e3828f",
    ),
    (
        "kahroba-dark",
        "Kahroba Dark",
        ThemeKind::Dark,
        "#423627",
        "#3c3123",
        "#1d1811",
        "#f2eee8",
        "#cfc9c1",
        "#ecbe83",
        "#71d6a0",
        "#e8878f",
    ),
    (
        "linen-dark",
        "Linen Dark",
        ThemeKind::Dark,
        "#383227",
        "#342e24",
        "#1d1a14",
        "#f2eee8",
        "#cdc8c1",
        "#d8a579",
        "#6ecf8b",
        "#e38292",
    ),
    (
        "moss-dark",
        "Moss Dark",
        ThemeKind::Dark,
        "#2a3627",
        "#273224",
        "#141a13",
        "#eaf2e8",
        "#c4ccc1",
        "#7dca8c",
        "#6ecf8b",
        "#e38b82",
    ),
    (
        "nilofar-dark",
        "Nilofar Dark",
        ThemeKind::Dark,
        "#293d40",
        "#25373a",
        "#121b1c",
        "#e9f0f1",
        "#c3ccce",
        "#86d4e9",
        "#74d3aa",
        "#e68b89",
    ),
    (
        "quartz-dark",
        "Quartz Dark",
        ThemeKind::Dark,
        "#2d2f34",
        "#292b30",
        "#151618",
        "#e8ebf2",
        "#c3c5cc",
        "#91a3d4",
        "#6ecfa1",
        "#e38285",
    ),
    (
        "sepehr-dark",
        "Sepehr Dark",
        ThemeKind::Dark,
        "#272c42",
        "#23283c",
        "#11131d",
        "#e8eaf2",
        "#c1c4cf",
        "#8398ec",
        "#71d6a0",
        "#e8878f",
    ),
    (
        "setareh-dark",
        "Setareh Dark",
        ThemeKind::Dark,
        "#2c2a35",
        "#27262f",
        "#111014",
        "#e6e5eb",
        "#c1c0c7",
        "#a69dd2",
        "#77d09b",
        "#e28d9a",
    ),
    (
        "simorgh-dark",
        "Simorgh Dark",
        ThemeKind::Dark,
        "#32233c",
        "#2d1f36",
        "#130d17",
        "#e9e1ee",
        "#c4bbca",
        "#efbf80",
        "#6ed995",
        "#ea8597",
    ),
    (
        "yasi-dark",
        "Yasi Dark",
        ThemeKind::Dark,
        "#2a2742",
        "#26233c",
        "#12111d",
        "#e9e8f2",
        "#c3c1cf",
        "#9383ec",
        "#71d69c",
        "#e8878f",
    ),
    (
        "zafaran-dark",
        "Zafaran Dark",
        ThemeKind::Dark,
        "#423a27",
        "#3c3523",
        "#1d1a11",
        "#f2efe8",
        "#cfcbc1",
        "#efc880",
        "#71d6a5",
        "#e8878a",
    ),
    (
        "zeytoon-dark",
        "Zeytoon Dark",
        ThemeKind::Dark,
        "#323f2a",
        "#2e3a26",
        "#161c12",
        "#ecf1e9",
        "#c7cdc3",
        "#a8e788",
        "#75d2a7",
        "#e48b8c",
    ),
    (
        "anar-light",
        "Anar Light",
        ThemeKind::Light,
        "#eed9dd",
        "#eaced3",
        "#d0939d",
        "#17080a",
        "#423234",
        "#c0203b",
        "#09805c",
        "#c72f14",
    ),
    (
        "baran-light",
        "Baran Light",
        ThemeKind::Light,
        "#dfe3e9",
        "#d6dbe2",
        "#a3b0c0",
        "#0c0f13",
        "#36393e",
        "#2f79b1",
        "#167341",
        "#b42733",
    ),
    (
        "ember-light",
        "Ember Light",
        ThemeKind::Light,
        "#ede8e5",
        "#e9e2df",
        "#cfc0ba",
        "#170c08",
        "#423834",
        "#994329",
        "#148545",
        "#c3331d",
    ),
    (
        "firouzeh-light",
        "Firouzeh Light",
        ThemeKind::Light,
        "#daeeed",
        "#d0e8e8",
        "#95cecd",
        "#081716",
        "#324241",
        "#c03820",
        "#0c7d45",
        "#c31821",
    ),
    (
        "harbor-light",
        "Harbor Light",
        ThemeKind::Light,
        "#e5e9ec",
        "#dfe3e7",
        "#bac3cb",
        "#081017",
        "#343b42",
        "#2c6f8c",
        "#148549",
        "#c3281d",
    ),
    (
        "heather-light",
        "Heather Light",
        ThemeKind::Light,
        "#ebe6eb",
        "#e6dfe6",
        "#c9bbc9",
        "#160817",
        "#413441",
        "#813993",
        "#148541",
        "#c31d33",
    ),
    (
        "kahroba-light",
        "Kahroba Light",
        ThemeKind::Light,
        "#eee5da",
        "#e9decf",
        "#cfb594",
        "#171008",
        "#423b32",
        "#bc7a24",
        "#0c7d41",
        "#c31826",
    ),
    (
        "linen-light",
        "Linen Light",
        ThemeKind::Light,
        "#efece7",
        "#ebe7e0",
        "#d4ccbf",
        "#171108",
        "#423d35",
        "#995d29",
        "#148536",
        "#c31d39",
    ),
    (
        "moss-light",
        "Moss Light",
        ThemeKind::Light,
        "#e3e9e2",
        "#dde3db",
        "#b8c6b5",
        "#0b1708",
        "#364134",
        "#2c773b",
        "#148536",
        "#c32e1d",
    ),
    (
        "nilofar-light",
        "Nilofar Light",
        ThemeKind::Light,
        "#dceaec",
        "#d1e4e7",
        "#98c3cb",
        "#091416",
        "#333f41",
        "#2899b8",
        "#0f7a4c",
        "#bf1f1c",
    ),
    (
        "quartz-light",
        "Quartz Light",
        ThemeKind::Light,
        "#e7e8e9",
        "#e0e1e3",
        "#bdbfc3",
        "#080d17",
        "#353941",
        "#375095",
        "#148550",
        "#c31d23",
    ),
    (
        "sepehr-light",
        "Sepehr Light",
        ThemeKind::Light,
        "#dadeee",
        "#cfd4e9",
        "#94a0cf",
        "#080b17",
        "#323542",
        "#2442bc",
        "#0c7d41",
        "#c31826",
    ),
    (
        "setareh-light",
        "Setareh Light",
        ThemeKind::Light,
        "#e1e0e8",
        "#d8d7e1",
        "#a9a5be",
        "#0d0c13",
        "#37363e",
        "#574a96",
        "#13763b",
        "#b92239",
    ),
    (
        "simorgh-light",
        "Simorgh Light",
        ThemeKind::Light,
        "#e6daee",
        "#dfcfe9",
        "#b794cf",
        "#110817",
        "#3c3242",
        "#c07b20",
        "#098035",
        "#c71435",
    ),
    (
        "yasi-light",
        "Yasi Light",
        ThemeKind::Light,
        "#dcdaee",
        "#d2cfe9",
        "#9b94cf",
        "#0a0817",
        "#343242",
        "#3b24bc",
        "#0c7d3d",
        "#c31826",
    ),
    (
        "zafaran-light",
        "Zafaran Light",
        ThemeKind::Light,
        "#f1ede1",
        "#ece6d6",
        "#d2c39b",
        "#1f190b",
        "#494336",
        "#c08820",
        "#0c7d46",
        "#c3181e",
    ),
    (
        "zeytoon-light",
        "Zeytoon Light",
        ThemeKind::Light,
        "#e2ecdc",
        "#dae6d2",
        "#adc99a",
        "#0e1609",
        "#384133",
        "#59b42c",
        "#117848",
        "#bc1f21",
    ),
];

fn tuple_to_theme(
    source: &str,
    row: (
        &str,
        &str,
        ThemeKind,
        &str,
        &str,
        &str,
        &str,
        &str,
        &str,
        &str,
        &str,
    ),
) -> Theme {
    Theme {
        id: row.0.to_string(),
        name: row.1.to_string(),
        kind: row.2,
        builtin: true,
        source: source.to_string(),
        bg: row.3.to_string(),
        panel: row.4.to_string(),
        line: row.5.to_string(),
        ink: row.6.to_string(),
        muted: row.7.to_string(),
        accent: row.8.to_string(),
        ok: row.9.to_string(),
        danger: row.10.to_string(),
    }
}

/// Returns all 35 built-in themes: SOLEXA Graphite + 34 mh3nj-themes.
pub fn builtin_themes() -> Vec<Theme> {
    let mut out = Vec::with_capacity(1 + MH3NJ_DATA.len());
    out.push(tuple_to_theme("SOLEXA Core", SOLEXA_GRAPHITE));
    for row in MH3NJ_DATA {
        out.push(tuple_to_theme("mh3nj-themes", *row));
    }
    out
}

pub fn find_theme(id: &str, custom: &[Theme]) -> Theme {
    if let Some(found) = custom.iter().find(|t| t.id == id) {
        return found.clone();
    }
    let builtins = builtin_themes();
    builtins
        .iter()
        .find(|t| t.id == id)
        .cloned()
        .unwrap_or_else(|| builtins.into_iter().next().unwrap())
}

pub fn parse_hex_rgb(hex: &str) -> Option<(u8, u8, u8)> {
    let s = hex.trim().strip_prefix('#')?;
    if s.len() == 3 {
        let r = u8::from_str_radix(&s[0..1].repeat(2), 16).ok()?;
        let g = u8::from_str_radix(&s[1..2].repeat(2), 16).ok()?;
        let b = u8::from_str_radix(&s[2..3].repeat(2), 16).ok()?;
        return Some((r, g, b));
    }
    if s.len() == 6 || s.len() == 8 {
        let r = u8::from_str_radix(&s[0..2], 16).ok()?;
        let g = u8::from_str_radix(&s[2..4], 16).ok()?;
        let b = u8::from_str_radix(&s[4..6], 16).ok()?;
        return Some((r, g, b));
    }
    None
}

pub fn normalize_hex(hex: &str) -> Option<String> {
    let (r, g, b) = parse_hex_rgb(hex)?;
    Some(format!("#{r:02x}{g:02x}{b:02x}"))
}

pub fn relative_luminance(hex: &str) -> f64 {
    let Some((r, g, b)) = parse_hex_rgb(hex) else {
        return 0.0;
    };
    let channel = |c: u8| {
        let s = c as f64 / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)
}

pub fn contrast_ratio(hex_a: &str, hex_b: &str) -> f64 {
    let l1 = relative_luminance(hex_a);
    let l2 = relative_luminance(hex_b);
    let (lighter, darker) = if l1 > l2 { (l1, l2) } else { (l2, l1) };
    (lighter + 0.05) / (darker + 0.05)
}

pub fn readable_ink(accent_hex: &str) -> &'static str {
    if relative_luminance(accent_hex) > 0.42 {
        "#12151b"
    } else {
        "#ffffff"
    }
}

/// Parses either a direct Solexa 8-token JSON theme or a VS Code theme JSON (mh3nj-themes format).
pub fn parse_theme_json(raw_json: &str, generated_id: &str) -> Result<Theme, String> {
    let v: Value = serde_json::from_str(raw_json).map_err(|_| "Invalid JSON syntax".to_string())?;
    let obj = v
        .as_object()
        .ok_or_else(|| "Theme JSON must be an object".to_string())?;

    if let (Some(bg), Some(panel), Some(accent)) = (
        obj.get("bg").and_then(|x| x.as_str()),
        obj.get("panel").and_then(|x| x.as_str()),
        obj.get("accent").and_then(|x| x.as_str()),
    ) {
        let pick = |key: &str| {
            obj.get(key)
                .and_then(|x| x.as_str())
                .and_then(normalize_hex)
                .ok_or_else(|| format!("Missing or invalid hex token: {key}"))
        };
        let kind = match obj.get("kind").and_then(|x| x.as_str()) {
            Some("light") => ThemeKind::Light,
            _ => ThemeKind::Dark,
        };
        return Ok(Theme {
            id: generated_id.to_string(),
            name: obj
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("Imported Theme")
                .trim()
                .to_string(),
            kind,
            builtin: false,
            source: "Imported JSON".to_string(),
            bg: normalize_hex(bg).ok_or("Invalid hex for bg")?,
            panel: normalize_hex(panel).ok_or("Invalid hex for panel")?,
            line: pick("line")?,
            ink: pick("ink")?,
            muted: pick("muted")?,
            accent: normalize_hex(accent).ok_or("Invalid hex for accent")?,
            ok: pick("ok")?,
            danger: pick("danger")?,
        });
    }

    if let Some(colors) = obj.get("colors").and_then(|x| x.as_object()) {
        let pick_any = |keys: &[&str], fallback: &str| -> String {
            for k in keys {
                if let Some(hex) = colors
                    .get(*k)
                    .and_then(|x| x.as_str())
                    .and_then(normalize_hex)
                {
                    return hex;
                }
            }
            fallback.to_string()
        };

        let raw_bg = pick_any(&["editor.background", "sideBar.background"], "#12151b");
        let kind = match obj.get("type").and_then(|x| x.as_str()) {
            Some("light") => ThemeKind::Light,
            Some("dark") => ThemeKind::Dark,
            _ if relative_luminance(&raw_bg) > 0.35 => ThemeKind::Light,
            _ => ThemeKind::Dark,
        };

        let (def_panel, def_line, def_ink, def_muted, def_accent, def_ok, def_danger) = match kind {
            ThemeKind::Light => (
                "#e6e1d8", "#cfc7b9", "#171108", "#423d35", "#995d29", "#148545", "#c3281d",
            ),
            ThemeKind::Dark => (
                "#1a1f28", "#2a3140", "#e7e9ee", "#8a93a6", "#e3a857", "#4fd1c5", "#e1616b",
            ),
        };

        return Ok(Theme {
            id: generated_id.to_string(),
            name: obj
                .get("name")
                .and_then(|x| x.as_str())
                .unwrap_or("Imported VS Code Theme")
                .trim()
                .to_string(),
            kind,
            builtin: false,
            source: "VS Code Import".to_string(),
            bg: raw_bg,
            panel: pick_any(
                &[
                    "sideBar.background",
                    "panel.background",
                    "editorWidget.background",
                ],
                def_panel,
            ),
            line: pick_any(
                &["panel.border", "sideBar.border", "editorGroup.border"],
                def_line,
            ),
            ink: pick_any(&["editor.foreground", "foreground"], def_ink),
            muted: pick_any(
                &["descriptionForeground", "tab.inactiveForeground"],
                def_muted,
            ),
            accent: pick_any(
                &[
                    "activityBarBadge.background",
                    "button.background",
                    "focusBorder",
                ],
                def_accent,
            ),
            ok: pick_any(&["charts.green", "terminal.ansiGreen"], def_ok),
            danger: pick_any(
                &["errorForeground", "charts.red", "terminal.ansiRed"],
                def_danger,
            ),
        });
    }

    Err("Unrecognized theme JSON structure".to_string())
}
