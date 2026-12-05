//! Offline reference fixtures derived from public Discord RTP Size documentation,
//! RFC 3550 and RFC 5285. No network, account, DAVE negotiation or hardware access.
//! The reference encryptor deliberately never calls the implementation's parser,
//! header serializer, encryptor, metadata stripper or nonce helper.

use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use discord_native_egui::voice::{
    MAX_MEDIA_FRAME, MAX_OPUS_PACKET, MAX_RTP_EXTENSION_BYTES, MAX_VOICE_PACKET, RtpHeader,
    VoiceCipher, VoiceError, VoicePacket, parse_rtp_layout,
};

const KEY: [u8; 32] = [0x35; 32];
const SSRC: u32 = 0x1234_5678;
const OPUS: &[u8] = &[0xf8, 0xff, 0xfe];
const ONE_BYTE: &[u8] = &[0x10, 0xa5, 0, 0x21, 0xb6, 0xc7, 0, 0];

/// Reusable independent fixture for the full session/DAVE/codec mock. `media`
/// may be an actual DAVE ciphertext frame; it is not interpreted by the fixture.
/// M=1, CC=2, X=1, P=1; AAD is 24 bytes, encrypted extension contents are 8 bytes.
pub fn reference_packet_with_extension(
    key: [u8; 32],
    ssrc: u32,
    media: &[u8],
    counter: u32,
) -> Vec<u8> {
    let mut aad = vec![
        0xb2, 0xf8, 0x01, 0x02, 0x01, 0x02, 0x03, 0x04, 0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0xbe, 0xde, 0, 2,
    ];
    aad[8..12].copy_from_slice(&ssrc.to_be_bytes());
    let mut plaintext = ONE_BYTE.to_vec();
    plaintext.extend_from_slice(media);
    plaintext.extend_from_slice(&[0x7a, 0x6b, 3]); // RTP padding need not be all zero.
    reference_encrypt(key, &aad, &plaintext, counter)
}

fn reference_encrypt(key: [u8; 32], aad: &[u8], plaintext: &[u8], counter: u32) -> Vec<u8> {
    let suffix = counter.to_be_bytes();
    let mut nonce = [0; 24];
    nonce[..4].copy_from_slice(&suffix);
    let encrypted = XChaCha20Poly1305::new((&key).into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .unwrap();
    let mut wire = aad.to_vec();
    wire.extend_from_slice(&encrypted);
    wire.extend_from_slice(&suffix);
    wire
}

fn reference_decrypt(key: [u8; 32], wire: &[u8], aad_len: usize) -> Vec<u8> {
    let end = wire.len() - 4;
    let mut nonce = [0; 24];
    nonce[..4].copy_from_slice(&wire[end..]);
    XChaCha20Poly1305::new((&key).into())
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &wire[aad_len..end],
                aad: &wire[..aad_len],
            },
        )
        .unwrap()
}

fn clear_header(cc: u8, marker: bool, padding: bool, extension: Option<(u16, u16)>) -> Vec<u8> {
    let mut aad = vec![
        0x80 | cc | if padding { 0x20 } else { 0 } | if extension.is_some() { 0x10 } else { 0 },
        if marker { 0xf8 } else { 0x78 },
        0x01,
        0x02,
        0x01,
        0x02,
        0x03,
        0x04,
        0x12,
        0x34,
        0x56,
        0x78,
    ];
    for index in 0..cc {
        aad.extend_from_slice(&(0x1020_3000u32 + u32::from(index)).to_be_bytes());
    }
    if let Some((profile, words)) = extension {
        aad.extend_from_slice(&profile.to_be_bytes());
        aad.extend_from_slice(&words.to_be_bytes());
    }
    aad
}

#[test]
fn independent_cc_x_marker_padding_fixture_preserves_exact_aad() {
    let wire = reference_packet_with_extension(KEY, SSRC, OPUS, 0x0102_0304);
    let layout = parse_rtp_layout(&wire).unwrap();
    assert_eq!(layout.base_header_len, 20);
    assert_eq!(layout.aad_len, 24); // NOT 32: contents are encrypted, not clear AAD.
    assert_eq!(layout.csrc_count, 2);
    assert_eq!(layout.extension_profile, Some(0xbede));
    assert_eq!(layout.extension_words, Some(2));
    assert_eq!(layout.extension_len(), 8);
    assert!(layout.marker && layout.padding);
    assert_eq!(
        layout.header,
        RtpHeader {
            sequence: 0x0102,
            timestamp: 0x0102_0304,
            ssrc: SSRC
        }
    );
    let mut expected_plaintext = ONE_BYTE.to_vec();
    expected_plaintext.extend_from_slice(OPUS);
    expected_plaintext.extend_from_slice(&[0x7a, 0x6b, 3]);
    assert_eq!(reference_decrypt(KEY, &wire, 24), expected_plaintext);
    let decoded = VoiceCipher::new(KEY).decrypt_with_metadata(&wire).unwrap();
    assert_eq!(decoded.packet.opus, OPUS);
    assert_eq!(decoded.aad, wire[..24]);
    assert_eq!(decoded.layout, layout);
    assert_eq!(decoded.padding_len, 3);
    assert_eq!(
        VoiceCipher::new_dave(KEY).decrypt(&wire).unwrap().opus,
        OPUS
    );
}

#[test]
fn transmitter_matches_independent_aead_and_rejects_full_extension_as_aad() {
    let aad = clear_header(2, true, true, Some((0xbede, 2)));
    let mut plaintext = ONE_BYTE.to_vec();
    plaintext.extend_from_slice(OPUS);
    plaintext.extend_from_slice(&[0x44, 2]);
    let mut sender = VoiceCipher::new(KEY);
    let mut incompatible_aad = aad.clone();
    incompatible_aad.extend_from_slice(ONE_BYTE);
    assert!(matches!(
        sender.encrypt_with_header(&incompatible_aad, &plaintext),
        Err(VoiceError::PacketLength)
    ));
    let wire = sender.encrypt_with_header(&aad, &plaintext).unwrap();
    assert_eq!(wire, reference_encrypt(KEY, &aad, &plaintext, 0));
    assert_eq!(reference_decrypt(KEY, &wire, 24), plaintext);
    assert_eq!(VoiceCipher::new(KEY).decrypt(&wire).unwrap().opus, OPUS);
}

#[test]
fn all_csrc_counts_and_marker_are_accepted_without_header_normalization() {
    for cc in 0..=15 {
        for marker in [false, true] {
            let aad = clear_header(cc, marker, false, None);
            let wire = reference_encrypt(KEY, &aad, OPUS, 1);
            let decoded = VoiceCipher::new(KEY).decrypt_with_metadata(&wire).unwrap();
            assert_eq!(decoded.layout.csrc_count, cc);
            assert_eq!(decoded.layout.marker, marker);
            assert_eq!(decoded.layout.base_header_len, 12 + usize::from(cc) * 4);
            assert_eq!(decoded.aad, aad);
            assert_eq!(decoded.packet.opus, OPUS);
        }
    }
}

#[test]
fn zero_length_one_byte_two_byte_and_unknown_profile_extensions() {
    let cases: &[(u16, &[u8])] = &[
        (0xbede, &[]),
        (0xbede, ONE_BYTE),
        (0xbede, &[0xf0, 0xff, 0xff, 0xff]), // ID 15 terminates; ignore remaining bytes.
        (0x1000, &[1, 2, 0xa5, 0xb6, 2, 0, 0, 0]), // Includes zero-length element.
        (0x100f, &[0, 255, 1, 0xa5]),        // Appbits ignored, ID 255 permitted.
        (0x1234, &[0xff, 0xff, 0xff, 0xff]), // Opaque profile, never parse as RFC 5285.
    ];
    for &(profile, extension) in cases {
        let aad = clear_header(
            0,
            false,
            false,
            Some((profile, (extension.len() / 4) as u16)),
        );
        let mut plaintext = extension.to_vec();
        plaintext.extend_from_slice(OPUS);
        let wire = reference_encrypt(KEY, &aad, &plaintext, 0);
        assert_eq!(VoiceCipher::new(KEY).decrypt(&wire).unwrap().opus, OPUS);
    }
}

#[test]
fn extension_word_length_bounds_and_truncated_clear_headers() {
    let maximum = clear_header(
        15,
        true,
        false,
        Some((0x1234, (MAX_RTP_EXTENSION_BYTES / 4) as u16)),
    );
    let mut plaintext = vec![0xa5; MAX_RTP_EXTENSION_BYTES];
    plaintext.extend_from_slice(OPUS);
    let wire = reference_encrypt(KEY, &maximum, &plaintext, 0);
    assert_eq!(VoiceCipher::new(KEY).decrypt(&wire).unwrap().opus, OPUS);
    for length in 0..maximum.len() {
        assert!(matches!(
            parse_rtp_layout(&maximum[..length]),
            Err(VoiceError::PacketLength)
        ));
    }
    for words in [65, u16::MAX] {
        let aad = clear_header(0, false, false, Some((0xbede, words)));
        assert!(matches!(
            parse_rtp_layout(&aad),
            Err(VoiceError::PacketLength)
        ));
    }
}

#[test]
fn every_clear_aad_byte_ciphertext_and_suffix_are_authenticated() {
    let valid = reference_packet_with_extension(KEY, SSRC, OPUS, 20);
    for offset in 0..valid.len() {
        let mut wire = valid.clone();
        wire[offset] ^= 1;
        let mut receiver = VoiceCipher::new(KEY);
        assert!(
            receiver.decrypt(&wire).is_err(),
            "tamper accepted at {offset}"
        );
        assert_eq!(
            receiver.decrypt(&valid).unwrap().opus,
            OPUS,
            "state poisoned at {offset}"
        );
    }
    let mut zero_words = valid.clone();
    zero_words[23] = 0; // Zero extension words is legal, but changing AAD is not.
    assert!(matches!(
        VoiceCipher::new(KEY).decrypt(&zero_words),
        Err(VoiceError::Authentication)
    ));
    // Changing only the preamble profile/length preserves clear-header framing:
    // it MUST fail AEAD, not reinterpret/strip the encrypted contents first.
    for offset in [20, 21, 23] {
        let mut wire = valid.clone();
        wire[offset] ^= 1;
        assert!(matches!(
            VoiceCipher::new(KEY).decrypt(&wire),
            Err(VoiceError::Authentication)
        ));
    }
}

#[test]
fn malformed_authenticated_extension_never_poisons_nonce_or_ssrc() {
    let cases: &[(u16, u16, &[u8])] = &[
        (0xbede, 1, &[0x1f, 0, 0, 0]), // Element length 16 overruns four bytes.
        (0xbede, 1, &[0x01, 0, 0, 0]), // Reserved ID 0 with nonzero length.
        (0x1000, 1, &[1, 3, 0, 0]),    // Two-byte length overruns its block.
        (0x1000, 1, &[0, 0, 0, 1]),    // Missing two-byte length octet.
        (0xbede, 2, &[]),              // Advertised contents exceed authenticated plaintext.
    ];
    let valid_aad = clear_header(0, false, false, None);
    for &(profile, words, extension) in cases {
        let mut aad = clear_header(1, false, false, Some((profile, words)));
        aad[8..12].copy_from_slice(&999u32.to_be_bytes());
        let mut plaintext = extension.to_vec();
        plaintext.extend_from_slice(OPUS);
        let malformed = reference_encrypt(KEY, &aad, &plaintext, 7);
        let mut receiver = VoiceCipher::new(KEY);
        assert!(receiver.decrypt(&malformed).is_err());
        // Same counter with a different SSRC succeeds; malformed input bound neither.
        let valid = reference_encrypt(KEY, &valid_aad, OPUS, 7);
        assert_eq!(receiver.decrypt(&valid).unwrap().opus, OPUS);
        assert!(matches!(receiver.decrypt(&valid), Err(VoiceError::Replay)));
    }
}

#[test]
fn rfc_padding_is_checked_after_authentication_and_cannot_consume_extension() {
    let aad = clear_header(0, false, true, Some((0xbede, 2)));
    for tail in [&[0][..], &[20][..], &[0, 0, 0, 8][..]] {
        let mut plaintext = ONE_BYTE.to_vec();
        plaintext.extend_from_slice(OPUS);
        plaintext.extend_from_slice(tail);
        let malformed = reference_encrypt(KEY, &aad, &plaintext, 5);
        let mut receiver = VoiceCipher::new(KEY);
        assert!(matches!(
            receiver.decrypt(&malformed),
            Err(VoiceError::PacketLength)
        ));
        let valid = reference_packet_with_extension(KEY, SSRC, OPUS, 5);
        assert_eq!(receiver.decrypt(&valid).unwrap().opus, OPUS);
    }
    let no_padding = reference_encrypt(KEY, &clear_header(0, false, false, None), OPUS, 6);
    assert_eq!(
        VoiceCipher::new(KEY).decrypt(&no_padding).unwrap().opus,
        OPUS
    );
    let consumes_all_media = reference_encrypt(KEY, &clear_header(0, false, true, None), &[1], 6);
    assert!(matches!(
        VoiceCipher::new(KEY).decrypt(&consumes_all_media),
        Err(VoiceError::PacketLength)
    ));
    let valid = reference_packet_with_extension(KEY, SSRC, OPUS, 10);
    let mut tampered_padding_count = valid.clone();
    // This encrypted plaintext byte contains the padding count; the wire's last
    // byte is a nonce byte and must NEVER be used as an RTP padding count.
    tampered_padding_count[24 + 8 + OPUS.len() + 2] ^= 3;
    assert!(matches!(
        VoiceCipher::new(KEY).decrypt(&tampered_padding_count),
        Err(VoiceError::Authentication)
    ));
}

#[test]
fn maximum_rfc_padding_does_not_count_toward_media_limit() {
    let aad = clear_header(15, true, true, Some((0x1234, 64)));
    let mut plaintext = vec![0xaa; MAX_RTP_EXTENSION_BYTES];
    plaintext.extend_from_slice(&vec![0x55; MAX_MEDIA_FRAME]);
    plaintext.extend_from_slice(&[0xcc; 254]);
    plaintext.push(255);
    let wire = reference_encrypt(KEY, &aad, &plaintext, 0);
    assert_eq!(wire.len(), MAX_VOICE_PACKET);
    let decoded = VoiceCipher::new_dave(KEY)
        .decrypt_with_metadata(&wire)
        .unwrap();
    assert_eq!(decoded.packet.opus.len(), MAX_MEDIA_FRAME);
    assert_eq!(decoded.padding_len, 255);
    assert!(matches!(
        VoiceCipher::new(KEY).decrypt(&wire),
        Err(VoiceError::PacketLength)
    ));
}

#[test]
fn failed_high_nonce_or_ssrc_does_not_poison_authenticated_receive_state() {
    let valid = reference_packet_with_extension(KEY, SSRC, OPUS, 3);
    let mut high_nonce = valid.clone();
    let end = high_nonce.len() - 4;
    high_nonce[end..].copy_from_slice(&u32::MAX.to_be_bytes());
    let mut receiver = VoiceCipher::new(KEY);
    assert!(matches!(
        receiver.decrypt(&high_nonce),
        Err(VoiceError::Authentication)
    ));
    assert_eq!(receiver.decrypt(&valid).unwrap().opus, OPUS);
    let wrong_sender = reference_packet_with_extension(KEY, SSRC + 1, OPUS, 4);
    assert!(matches!(
        receiver.decrypt(&wrong_sender),
        Err(VoiceError::UnexpectedSsrc)
    ));
    let correct_sender = reference_packet_with_extension(KEY, SSRC, OPUS, 4);
    assert_eq!(receiver.decrypt(&correct_sender).unwrap().opus, OPUS);
}

#[test]
fn version_payload_type_media_limits_and_legacy_literals() {
    let packet = VoicePacket {
        header: RtpHeader {
            sequence: 1,
            timestamp: 960,
            ssrc: SSRC,
        },
        opus: OPUS.to_vec(),
    };
    let wire = VoiceCipher::new(KEY).encrypt(&packet).unwrap();
    assert_eq!(wire.len(), 12 + OPUS.len() + 16 + 4);
    assert_eq!(
        VoiceCipher::new(KEY).decrypt(&wire).unwrap().header,
        packet.header
    );
    for version in [0x00, 0x40, 0xc0] {
        let mut aad = clear_header(0, false, false, None);
        aad[0] = version;
        assert!(matches!(
            parse_rtp_layout(&aad),
            Err(VoiceError::UnsupportedHeader)
        ));
    }
    for payload_type in [0, 119, 121, 0xff] {
        let mut aad = clear_header(0, false, false, None);
        aad[1] = payload_type;
        assert!(matches!(
            parse_rtp_layout(&aad),
            Err(VoiceError::UnsupportedHeader)
        ));
    }
    let aad = clear_header(0, false, false, None);
    for media_len in [0, MAX_OPUS_PACKET + 1] {
        let wire = reference_encrypt(KEY, &aad, &vec![0x55; media_len], 0);
        assert!(matches!(
            VoiceCipher::new(KEY).decrypt(&wire),
            Err(VoiceError::PacketLength)
        ));
    }
}
