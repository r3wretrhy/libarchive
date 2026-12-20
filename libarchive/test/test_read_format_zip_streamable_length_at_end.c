/* SPDX-License-Identifier: BSD-2-Clause */

#include "test.h"

DEFINE_TEST(test_read_format_zip_streamable_length_at_end)
{
	const char *refname =
	    "test_read_format_zip_streamable_length_at_end.zip";
	struct archive_entry *entry;
	struct archive *a;
	char *archive_data;
	size_t archive_size;

	extract_reference_file(refname);
	archive_data = slurpfile(&archive_size, "%s", refname);
	assert((a = archive_read_new()) != NULL);
	assertEqualIntA(a, ARCHIVE_OK,
	    archive_read_support_format_zip_streamable(a));
	assertEqualIntA(a, ARCHIVE_OK,
	    read_open_memory(a, archive_data, archive_size, 7));

	assertEqualIntA(a, ARCHIVE_OK, archive_read_next_header(a, &entry));
	assertEqualString("readme.txt", archive_entry_pathname(entry));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_data_skip(a));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_next_header(a, &entry));
	assertEqualString("hidden.sh", archive_entry_pathname(entry));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_data_skip(a));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_next_header(a, &entry));
	assertEqualString("b.txt", archive_entry_pathname(entry));
	assertEqualIntA(a, ARCHIVE_EOF, archive_read_next_header(a, &entry));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_close(a));
	assertEqualInt(ARCHIVE_OK, archive_read_free(a));
	free(archive_data);
}

/*
 * Construct a minimal Info-ZIP-style encrypted ZIP in memory:
 * two stored entries ("a.txt" and "b.txt") with general-purpose bit 0
 * (encrypted) and bit 3 (data descriptor) set, and nonzero compressed size
 * recorded in each local file header.
 */
static size_t
build_infozip_encrypted_stream(unsigned char *buf, size_t cap)
{
	static const char *names[2] = { "a.txt", "b.txt" };
	/* 12-byte ZipCrypto header + 6-byte ciphertext (dummy bytes; never decrypted). */
	static const unsigned char payload[18] = {
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
		0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
		0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
	};
	size_t offsets[2];
	size_t pos = 0;
	size_t cd_start;
	int i;

	for (i = 0; i < 2; i++) {
		size_t nlen = strlen(names[i]);
		offsets[i] = pos;
		/* Local file header (30 bytes + name) */
		assert(pos + 30 + nlen + sizeof(payload) + 16 <= cap);
		buf[pos++] = 'P'; buf[pos++] = 'K'; buf[pos++] = 3; buf[pos++] = 4;
		/* version needed = 20 */
		buf[pos++] = 20; buf[pos++] = 0;
		/* flags = 0x0009 (bit 0 encrypted | bit 3 data descriptor) */
		buf[pos++] = 0x09; buf[pos++] = 0x00;
		/* compression method = 0 (stored) */
		buf[pos++] = 0; buf[pos++] = 0;
		/* mtime, mdate */
		buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0x21; buf[pos++] = 0;
		/* crc32 (0 in local header when bit 3 set) */
		buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		/* compressed size = 18 (nonzero, as Info-ZIP writes) */
		buf[pos++] = 18; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		/* uncompressed size = 6 */
		buf[pos++] = 6; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		/* filename length, extra length */
		buf[pos++] = (unsigned char)nlen; buf[pos++] = 0;
		buf[pos++] = 0; buf[pos++] = 0;
		memcpy(buf + pos, names[i], nlen);
		pos += nlen;
		/* encrypted payload */
		memcpy(buf + pos, payload, sizeof(payload));
		pos += sizeof(payload);
		/* Data descriptor with signature PK\x07\x08 */
		buf[pos++] = 'P'; buf[pos++] = 'K'; buf[pos++] = 7; buf[pos++] = 8;
		/* crc32, compressed size = 18, uncompressed size = 6 */
		buf[pos++] = 0x11; buf[pos++] = 0x22; buf[pos++] = 0x33; buf[pos++] = 0x44;
		buf[pos++] = 18; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		buf[pos++] = 6; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
	}

	cd_start = pos;
	for (i = 0; i < 2; i++) {
		size_t nlen = strlen(names[i]);
		assert(pos + 46 + nlen <= cap);
		buf[pos++] = 'P'; buf[pos++] = 'K'; buf[pos++] = 1; buf[pos++] = 2;
		/* version made by, version needed */
		buf[pos++] = 20; buf[pos++] = 0; buf[pos++] = 20; buf[pos++] = 0;
		/* flags = 0x0009, method = 0 */
		buf[pos++] = 0x09; buf[pos++] = 0x00; buf[pos++] = 0; buf[pos++] = 0;
		/* mtime, mdate */
		buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0x21; buf[pos++] = 0;
		/* crc32, compressed size = 18, uncompressed size = 6 */
		buf[pos++] = 0x11; buf[pos++] = 0x22; buf[pos++] = 0x33; buf[pos++] = 0x44;
		buf[pos++] = 18; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		buf[pos++] = 6; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		/* name len, extra len, comment len, disk, internal/external attrs */
		buf[pos++] = (unsigned char)nlen; buf[pos++] = 0;
		buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		/* local header offset */
		buf[pos++] = (unsigned char)(offsets[i] & 0xff);
		buf[pos++] = (unsigned char)((offsets[i] >> 8) & 0xff);
		buf[pos++] = 0; buf[pos++] = 0;
		memcpy(buf + pos, names[i], nlen);
		pos += nlen;
	}

	/* End of central directory (22 bytes) */
	assert(pos + 22 <= cap);
	{
		size_t cd_size = pos - cd_start;
		buf[pos++] = 'P'; buf[pos++] = 'K'; buf[pos++] = 5; buf[pos++] = 6;
		buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0; buf[pos++] = 0;
		buf[pos++] = 2; buf[pos++] = 0; buf[pos++] = 2; buf[pos++] = 0;
		buf[pos++] = (unsigned char)(cd_size & 0xff);
		buf[pos++] = (unsigned char)((cd_size >> 8) & 0xff);
		buf[pos++] = 0; buf[pos++] = 0;
		buf[pos++] = (unsigned char)(cd_start & 0xff);
		buf[pos++] = (unsigned char)((cd_start >> 8) & 0xff);
		buf[pos++] = 0; buf[pos++] = 0;
		buf[pos++] = 0; buf[pos++] = 0;
	}
	return pos;
}

DEFINE_TEST(test_read_format_zip_streamable_skip_encrypted)
{
	unsigned char archive_data[512];
	size_t archive_size;
	struct archive_entry *entry;
	struct archive *a;

	archive_size = build_infozip_encrypted_stream(archive_data,
	    sizeof(archive_data));

	assert((a = archive_read_new()) != NULL);
	assertEqualIntA(a, ARCHIVE_OK,
	    archive_read_support_format_zip_streamable(a));
	assertEqualIntA(a, ARCHIVE_OK,
	    read_open_memory(a, archive_data, archive_size, 7));

	/* Listing without a passphrase must succeed for every entry. */
	assertEqualIntA(a, ARCHIVE_OK, archive_read_next_header(a, &entry));
	assertEqualString("a.txt", archive_entry_pathname(entry));
	assertEqualInt(1, archive_entry_is_data_encrypted(entry));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_next_header(a, &entry));
	assertEqualString("b.txt", archive_entry_pathname(entry));
	assertEqualInt(1, archive_entry_is_data_encrypted(entry));
	assertEqualIntA(a, ARCHIVE_EOF, archive_read_next_header(a, &entry));
	assertEqualIntA(a, ARCHIVE_OK, archive_read_close(a));
	assertEqualInt(ARCHIVE_OK, archive_read_free(a));
}
