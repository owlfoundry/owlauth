//! Shared vocabulary for Project-owned Hosted Auth presentation.

macro_rules! labels {
    ($name:ident { $($variant:ident => $tag:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Deserialize, serde::Serialize, utoipa::ToSchema)]
        pub enum $name {
            $(#[serde(rename = $tag)] #[schema(rename = $tag)] $variant),+
        }

        impl $name {
            pub const LABELS: &'static [&'static str] = &[$($tag),+];

            #[must_use]
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $tag),+ }
            }
        }
    };
}

labels!(AccentTheme {
    Teal => "teal", Neutral => "neutral", Blue => "blue", Indigo => "indigo",
    Emerald => "emerald", Amber => "amber", Rose => "rose",
});
labels!(ColorScheme { System => "system", Light => "light", Dark => "dark" });
labels!(SurfaceStyle { Grid => "grid", Plain => "plain" });
labels!(HostedLocale {
    En => "en", ZhCn => "zh-CN", ZhTw => "zh-TW", Ja => "ja", Ko => "ko",
    Es => "es", PtBr => "pt-BR", Fr => "fr", De => "de", Ar => "ar",
});

impl HostedLocale {
    /// Normalize a bounded, optional UI language preference. Control settings use canonical tags.
    #[must_use]
    pub fn normalize(value: &str) -> Option<Self> {
        if value.len() > 64 {
            return None;
        }
        let normalized = value.trim().to_ascii_lowercase();
        let mut parts = normalized.split('-');
        let first = parts.next()?;
        let parts_valid = normalized.split('-').all(|part| {
            !part.is_empty()
                && part.len() <= 8
                && part.bytes().all(|byte| byte.is_ascii_alphanumeric())
        });
        if !parts_valid {
            return None;
        }
        Some(match first {
            "en" => Self::En,
            "zh" if parts.any(|part| matches!(part, "hant" | "tw" | "hk" | "mo")) => Self::ZhTw,
            "zh" => Self::ZhCn,
            "ja" => Self::Ja,
            "ko" => Self::Ko,
            "es" => Self::Es,
            "pt" => Self::PtBr,
            "fr" => Self::Fr,
            "de" => Self::De,
            "ar" => Self::Ar,
            _ => return None,
        })
    }
}

response!(HostedPresentation {
    accent_theme: AccentTheme,
    color_scheme: ColorScheme,
    surface_style: SurfaceStyle,
    show_powered_by: bool,
    default_locale: HostedLocale,
});

impl Default for HostedPresentation {
    fn default() -> Self {
        Self {
            accent_theme: AccentTheme::Teal,
            color_scheme: ColorScheme::System,
            surface_style: SurfaceStyle::Grid,
            show_powered_by: true,
            default_locale: HostedLocale::En,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::HostedLocale;

    #[test]
    fn normalizes_supported_language_preferences() {
        for (input, expected) in [
            ("ZH-hant-HK", Some(HostedLocale::ZhTw)),
            ("zh-MO", Some(HostedLocale::ZhTw)),
            ("zh-Hans", Some(HostedLocale::ZhCn)),
            ("pt-PT", Some(HostedLocale::PtBr)),
            ("ar-SA", Some(HostedLocale::Ar)),
            ("ja-", None),
            ("en<script>", None),
            ("it-IT", None),
        ] {
            assert_eq!(HostedLocale::normalize(input), expected, "{input}");
        }
    }
}
