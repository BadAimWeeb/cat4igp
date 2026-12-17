use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WireguardAnswered {
    Unanswered,
    Answered,
    RejectedGeneric,
    RejectedNoIpStack,
    RejectedFakeTCPNotSupported,
    RejectedPortExhausted,
    Unknown,
    UnknownCode(i16),
}

impl WireguardAnswered {
    const LABELS: [&str; 6] = ["Unanswered", "Answered", "RejectedGeneric", "RejectedNoIpStack", "RejectedFakeTCPNotSupported", "RejectedPortExhausted"];

    pub fn from_snapshot_code(value: i16, extended_answers: bool) -> Self {
        match value {
            5 if !extended_answers => Self::RejectedNoIpStack,
            6.. if !extended_answers => Self::Unanswered,
            ..=-1 if !extended_answers => Self::Unknown,
            _ => Self::from(value),
        }
    }
}

impl From<i16> for WireguardAnswered {
    fn from(value: i16) -> Self {
        match value {
            0 => Self::Unanswered,
            1 => Self::Answered,
            2 => Self::RejectedGeneric,
            3 => Self::RejectedNoIpStack,
            4 => Self::RejectedFakeTCPNotSupported,
            5 => Self::RejectedPortExhausted,
            _ => Self::UnknownCode(value),
        }
    }
}

impl From<WireguardAnswered> for i16 {
    fn from(answered: WireguardAnswered) -> Self {
        use WireguardAnswered::*;
        match answered {
            Unanswered => 0,
            Answered => 1,
            RejectedGeneric => 2,
            RejectedNoIpStack => 3,
            RejectedFakeTCPNotSupported => 4,
            RejectedPortExhausted => 5,
            Unknown => -1,
            UnknownCode(value) => value,
        }
    }
}

impl Serialize for WireguardAnswered {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Unknown => serializer.serialize_str("Unknown"),
            Self::UnknownCode(value) => serializer.collect_str(&format_args!("UnknownCode{value}")),
            known => serializer.serialize_str(Self::LABELS[i16::from(known.clone()) as usize]),
        }
    }
}

impl<'de> Deserialize<'de> for WireguardAnswered {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let label = String::deserialize(deserializer)?;
        if let Some(code) = Self::LABELS.iter().position(|known| *known == label) {
            return Ok(Self::from(code as i16));
        }
        if label == "Unknown" { return Ok(Self::Unknown); }
        label.strip_prefix("UnknownCode").and_then(|code| code.parse().ok()).map(Self::UnknownCode)
            .ok_or_else(|| serde::de::Error::custom("invalid WireGuard answer label"))
    }
}

#[cfg(test)]
#[test]
fn extended_wireguard_answers_preserve_unknown_codes() {
    use WireguardAnswered::*;
    assert_eq!(WireguardAnswered::from_snapshot_code(5, false), RejectedNoIpStack);
    assert_eq!(WireguardAnswered::from_snapshot_code(5, true), RejectedPortExhausted);
    assert_eq!(WireguardAnswered::from_snapshot_code(6, false), Unanswered);
    for code in [6, i16::MAX, i16::MIN] {
        let decoded = WireguardAnswered::from_snapshot_code(code, true);
        let json = format!("\"UnknownCode{code}\"");
        assert_eq!(serde_json::to_string(&decoded).unwrap(), json);
        assert_eq!(i16::from(serde_json::from_str::<WireguardAnswered>(&json).unwrap()), code);
    }
}
