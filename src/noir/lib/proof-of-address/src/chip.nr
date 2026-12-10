use crate::{CANONICAL_ADDRESS_MAX_LEN, CANONICAL_ADDRESS_VERSION};
use utils::{check_zero_padding, find_subarray_index, types::EContentData};

/// The largest DG11 an address proof reads
pub global DG11_MAX_LEN: u32 = 1024;

// ICAO 9303 lists 15 elements for DG11, its tag list included
global DG11_MAX_ELEMENTS: u32 = 24;

global DG11_TAG: u32 = 0x6b;
global DG11_ADDRESS_TAG: u32 = 0x5f42;

// ICAO 9303 separates an address's lines with "<"
global LINE_SEPARATOR: u8 = 0x3c;
global LINE_FEED: u8 = 0x0a;

// A tag, length and long-form length read near the end of DG11 stay inside this
global READ_MARGIN: u32 = 5;

struct Tlv {
    tag: u32,
    value_start: u32,
    value_end: u32,
}

/// Checks DG11's hash, with the algorithm eContent hashes its data groups with, is among the
/// hashes eContent signs
pub fn check_dg11_in_e_content_sha1(
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
    e_content: EContentData,
    e_content_size: u32,
) {
    check_hash_in_e_content(
        sha1::sha1::sha1_var(BoundedVec::from_parts(dg11, dg11_len)),
        e_content,
        e_content_size,
    );
}

pub fn check_dg11_in_e_content_sha224(
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
    e_content: EContentData,
    e_content_size: u32,
) {
    check_hash_in_e_content(
        sha256::sha224_var(dg11, dg11_len),
        e_content,
        e_content_size,
    );
}

pub fn check_dg11_in_e_content_sha256(
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
    e_content: EContentData,
    e_content_size: u32,
) {
    check_hash_in_e_content(
        sha256::sha256_var(dg11, dg11_len),
        e_content,
        e_content_size,
    );
}

pub fn check_dg11_in_e_content_sha384(
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
    e_content: EContentData,
    e_content_size: u32,
) {
    check_hash_in_e_content(
        sha512::sha384::sha384_var(BoundedVec::from_parts(dg11, dg11_len)),
        e_content,
        e_content_size,
    );
}

pub fn check_dg11_in_e_content_sha512(
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
    e_content: EContentData,
    e_content_size: u32,
) {
    check_hash_in_e_content(
        sha512::sha512::sha512_var(BoundedVec::from_parts(dg11, dg11_len)),
        e_content,
        e_content_size,
    );
}

fn check_hash_in_e_content<let HASH_SIZE: u32>(
    hash: [u8; HASH_SIZE],
    e_content: EContentData,
    e_content_size: u32,
) {
    check_zero_padding(e_content, e_content_size);
    let offset = find_subarray_index(hash, e_content);
    assert(offset + HASH_SIZE <= e_content_size, "Hash of DG11 not found in eContent");
}

/// The canonical address DG11 carries: the lines of its address element (tag 5F42), split at "<",
/// empty lines dropped, joined with "\n" and kept as signed. The same bytes as the utils
/// package's encodeAddress for a DG11.
pub fn dg11_address(
    dg11: [u8; DG11_MAX_LEN],
    dg11_len: u32,
) -> ([u8; CANONICAL_ADDRESS_MAX_LEN], u32) {
    assert(dg11_len <= DG11_MAX_LEN, "DG11 is too long");

    let mut bytes = [0 as u8; DG11_MAX_LEN + READ_MARGIN];
    for i in 0..DG11_MAX_LEN {
        bytes[i] = dg11[i];
    }

    let template = read_tlv(bytes, 0);
    assert(template.tag == DG11_TAG, "Not a DG11");
    assert(template.value_end == dg11_len, "DG11 length does not match its template");

    // Walks the template's elements from its start, so the address found is one of them and not
    // bytes inside another element's value
    let mut offset = template.value_start;
    let mut found = false;
    let mut address_start = 0;
    let mut address_end = 0;
    for _ in 0..DG11_MAX_ELEMENTS {
        let active = offset < template.value_end;
        let element = read_tlv(bytes, if active { offset } else { 0 });
        if active {
            assert(element.value_end <= template.value_end, "DG11 element overruns its template");
            if (element.tag == DG11_ADDRESS_TAG) & !found {
                found = true;
                address_start = element.value_start;
                address_end = element.value_end;
            }
            offset = element.value_end;
        }
    }
    assert(found, "DG11 has no address");

    lines_to_canonical_address(bytes, address_start, address_end - address_start)
}

// One BER-TLV: a one- or two-byte tag, then a short length or a long one of one or two bytes
fn read_tlv(bytes: [u8; DG11_MAX_LEN + READ_MARGIN], offset: u32) -> Tlv {
    assert(offset < DG11_MAX_LEN, "DG11 element out of range");
    let first = bytes[offset];
    let two_byte_tag = (first & 0x1f) == 0x1f;
    let tag = if two_byte_tag {
        (first as u32) * 256 + bytes[offset + 1] as u32
    } else {
        first as u32
    };

    let length_offset = if two_byte_tag { offset + 2 } else { offset + 1 };
    let length_byte = bytes[length_offset];
    let mut length = length_byte as u32;
    let mut value_start = length_offset + 1;
    if length_byte == 0x81 {
        length = bytes[length_offset + 1] as u32;
        value_start = length_offset + 2;
    } else if length_byte == 0x82 {
        length = (bytes[length_offset + 1] as u32) * 256 + bytes[length_offset + 2] as u32;
        value_start = length_offset + 3;
    } else {
        assert(length_byte < 0x80, "Unsupported DG11 length");
    }

    Tlv { tag, value_start, value_end: value_start + length }
}

fn lines_to_canonical_address(
    bytes: [u8; DG11_MAX_LEN + READ_MARGIN],
    start: u32,
    len: u32,
) -> ([u8; CANONICAL_ADDRESS_MAX_LEN], u32) {
    // Each line feed replaces at least one separator, so the text is never longer than the element
    assert(len < CANONICAL_ADDRESS_MAX_LEN, "DG11 address is too long");

    // Writes always happen, to the slot past the address when a byte is dropped: a write inside a
    // branch would merge the whole array at every step
    let mut buffer = [0 as u8; CANONICAL_ADDRESS_MAX_LEN + 1];
    buffer[0] = CANONICAL_ADDRESS_VERSION;
    let mut address_len = 1;
    let mut separated = false;
    for i in 0..CANONICAL_ADDRESS_MAX_LEN - 1 {
        let in_address = i < len;
        let byte = bytes[if in_address { start + i } else { 0 }];
        let is_separator = byte == LINE_SEPARATOR;
        let kept = in_address & !is_separator;
        let fed = kept & separated & (address_len > 1);

        buffer[if fed {
            address_len
        } else {
            CANONICAL_ADDRESS_MAX_LEN
        }] = LINE_FEED;
        address_len += fed as u32;

        buffer[if kept {
            address_len
        } else {
            CANONICAL_ADDRESS_MAX_LEN
        }] = byte;
        address_len += kept as u32;
        separated = if in_address { is_separator } else { separated };
    }

    let mut address = [0 as u8; CANONICAL_ADDRESS_MAX_LEN];
    for i in 0..CANONICAL_ADDRESS_MAX_LEN {
        address[i] = buffer[i];
    }

    (address, address_len)
}

mod tests {
    use crate::CANONICAL_ADDRESS_MAX_LEN;
    use super::{dg11_address, DG11_MAX_LEN};

    // A DG11 template holding its tag list, a name and the given address element value
    fn dg11<let N: u32>(address: str<N>) -> ([u8; DG11_MAX_LEN], u32) {
        let name = "MUSTERMANN<<ERIKA".as_bytes();
        let value = address.as_bytes();
        let mut bytes = [0 as u8; DG11_MAX_LEN];
        let body_len = 4 + 3 + name.len() + 3 + N + (if N >= 128 { 1 } else { 0 });

        bytes[0] = 0x6b;
        let mut i = 1;
        if body_len >= 128 {
            bytes[1] = 0x81;
            bytes[2] = body_len as u8;
            i = 3;
        } else {
            bytes[1] = body_len as u8;
            i = 2;
        }

        let tag_list = [0x5c, 0x02, 0x5f, 0x42];
        for j in 0..4 {
            bytes[i + j] = tag_list[j];
        }
        i += 4;

        bytes[i] = 0x5f;
        bytes[i + 1] = 0x0e;
        bytes[i + 2] = name.len() as u8;
        i += 3;
        for j in 0..name.len() {
            bytes[i + j] = name[j];
        }
        i += name.len();

        bytes[i] = 0x5f;
        bytes[i + 1] = 0x42;
        if N >= 128 {
            bytes[i + 2] = 0x81;
            bytes[i + 3] = N as u8;
            i += 4;
        } else {
            bytes[i + 2] = N as u8;
            i += 3;
        }
        for j in 0..N {
            bytes[i + j] = value[j];
        }

        (bytes, i + N)
    }

    fn expect<let N: u32>(dg11: ([u8; DG11_MAX_LEN], u32), text: str<N>) {
        let (address, address_len) = dg11_address(dg11.0, dg11.1);
        let expected = text.as_bytes();

        assert_eq(address_len, N + 1);
        assert_eq(address[0], 1);
        for i in 0..N {
            assert_eq(address[i + 1], expected[i]);
        }
        for i in N + 1..CANONICAL_ADDRESS_MAX_LEN {
            assert_eq(address[i], 0);
        }
    }

    #[test]
    fn test_splits_the_address_at_the_line_separator() {
        expect(
            dg11("HEIDESTRASSE 17<51147 KOELN"),
            "HEIDESTRASSE 17\n51147 KOELN",
        );
    }

    #[test]
    fn test_drops_empty_lines_wherever_they_are() {
        expect(
            dg11("<HEIDESTRASSE 17<<51147 KOELN<"),
            "HEIDESTRASSE 17\n51147 KOELN",
        );
    }

    #[test]
    fn test_keeps_the_text_as_signed() {
        expect(
            dg11("HEIDESTRASSE  17 <51147 KÖLN"),
            "HEIDESTRASSE  17 \n51147 KÖLN",
        );
    }

    #[test]
    fn test_reads_long_form_lengths() {
        let value = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA<51147 KOELN";
        let (address, address_len) = dg11_address(dg11(value).0, dg11(value).1);

        // One separator becomes one line feed, so the text is as long as the element
        assert_eq(address_len, 1 + value.as_bytes().len());
        assert_eq(address[1 + 150], 0x0a);
    }

    #[test(should_fail_with = "DG11 has no address")]
    fn test_refuses_a_dg11_without_an_address() {
        let mut bytes = [0 as u8; DG11_MAX_LEN];
        let content = [0x6b, 0x07, 0x5f, 0x0e, 0x04, 0x45, 0x52, 0x49, 0x4b];
        for i in 0..9 {
            bytes[i] = content[i];
        }

        let _ = dg11_address(bytes, 9);
    }

    #[test(should_fail_with = "Not a DG11")]
    fn test_refuses_another_data_group() {
        let (mut bytes, len) = dg11("HEIDESTRASSE 17<51147 KOELN");
        bytes[0] = 0x6d;
        let _ = dg11_address(bytes, len);
    }

    #[test(should_fail_with = "DG11 length does not match its template")]
    fn test_refuses_a_length_other_than_the_template() {
        let (bytes, len) = dg11("HEIDESTRASSE 17<51147 KOELN");
        let _ = dg11_address(bytes, len + 1);
    }

    #[test(should_fail_with = "DG11 has no address")]
    fn test_ignores_an_address_tag_inside_another_element() {
        // The name's value holds the bytes 5F 42 03 "ABC"
        let mut bytes = [0 as u8; DG11_MAX_LEN];
        let content = [0x6b, 0x09, 0x5f, 0x0e, 0x06, 0x5f, 0x42, 0x03, 0x41, 0x42, 0x43];
        for i in 0..11 {
            bytes[i] = content[i];
        }

        let _ = dg11_address(bytes, 11);
    }
}
