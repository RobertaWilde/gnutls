/*
 * Copyright (C) 2026 Free Software Foundation, Inc.
 *
 * This file is part of GnuTLS.
 *
 * The GnuTLS is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public License
 * as published by the Free Software Foundation; either version 2.1 of
 * the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>
 *
 */

#include "gnutls_int.h"
#include "errors.h"
#include "debug.h"
#include "handshake-transcript.h"
#include "hash_int.h"
#include "num.h"

#define TRANSCRIPT_DIGEST GNUTLS_DIG_SHA256
#define TRANSCRIPT_DIGEST_SIZE GNUTLS_HANDSHAKE_TRANSCRIPT_DIGEST_SIZE

typedef struct transcript_message_desc_st {
	gnutls_handshake_description_t type;
	uint32_t length;
	uint8_t digest[TRANSCRIPT_DIGEST_SIZE];
} transcript_message_desc_st;

struct handshake_transcript_st {
	uint64_t handshake;
	unsigned int messages_seen;
	unsigned int messages_alloc;
	handshake_transcript_message_st *messages;
	gnutls_buffer_st snapshot;
	unsigned int digest_size;
	gnutls_handshake_transcript_status_t comparison_result;
	unsigned int mismatch_message;
	unsigned int mismatch_offset;
	gnutls_handshake_description_t mismatch_type;
	bool finalized;
};

static const char *
transcript_status_str(gnutls_handshake_transcript_status_t status)
{
	switch (status) {
	case GNUTLS_HANDSHAKE_TRANSCRIPT_UNCHECKED:
		return "unchecked";
	case GNUTLS_HANDSHAKE_TRANSCRIPT_MATCH:
		return "match";
	case GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_REORDER:
		return "reorder";
	case GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_MISSING:
		return "missing";
	case GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DUPLICATE:
		return "duplicate";
	case GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DIGEST_LENGTH:
		return "digest-length";
	case GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_CONTENT:
	default:
		return "content";
	}
}

static struct handshake_transcript_st *
transcript_get(gnutls_session_t session)
{
	return session->internals.handshake_transcript;
}

static int transcript_ensure(gnutls_session_t session)
{
	struct handshake_transcript_st *record = transcript_get(session);

	if (record != NULL)
		return 0;

	record = gnutls_calloc(1, sizeof(*record));
	if (record == NULL)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	_gnutls_buffer_init(&record->snapshot);
	session->internals.handshake_transcript = record;
	return 0;
}

static void transcript_reset_record(struct handshake_transcript_st *record,
				    bool new_handshake)
{
	gnutls_free(record->messages);
	record->messages = NULL;
	record->messages_seen = 0;
	record->messages_alloc = 0;

	_gnutls_buffer_reset(&record->snapshot);

	record->digest_size = 0;
	record->comparison_result = GNUTLS_HANDSHAKE_TRANSCRIPT_UNCHECKED;
	record->finalized = false;
	record->mismatch_message = 0;
	record->mismatch_offset = 0;
	record->mismatch_type = GNUTLS_HANDSHAKE_HELLO_REQUEST;

	if (new_handshake)
		record->handshake++;
}

int _gnutls_handshake_transcript_start(gnutls_session_t session)
{
	int ret;

	ret = transcript_ensure(session);
	if (ret < 0)
		return ret;

	transcript_reset_record(transcript_get(session), true);
	return 0;
}

void _gnutls_handshake_transcript_reset(gnutls_session_t session)
{
	struct handshake_transcript_st *record = transcript_get(session);

	if (record != NULL)
		transcript_reset_record(record, false);
}

void _gnutls_handshake_transcript_deinit(gnutls_session_t session)
{
	struct handshake_transcript_st *record = transcript_get(session);

	if (record == NULL)
		return;

	gnutls_free(record->messages);
	_gnutls_buffer_clear(&record->snapshot);
	gnutls_free(record);
	session->internals.handshake_transcript = NULL;
}

static int transcript_grow(struct handshake_transcript_st *record)
{
	unsigned int new_alloc;
	handshake_transcript_message_st *messages;

	if (record->messages_seen < record->messages_alloc)
		return 0;

	if (record->messages_alloc == 0)
		new_alloc = 8;
	else if (record->messages_alloc > UINT_MAX / 2)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);
	else
		new_alloc = record->messages_alloc * 2;

	if (new_alloc > UINT_MAX / sizeof(*messages))
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	messages = gnutls_realloc(record->messages,
				  new_alloc * sizeof(*messages));
	if (messages == NULL)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	record->messages = messages;
	record->messages_alloc = new_alloc;
	return 0;
}

int _gnutls_handshake_transcript_add(gnutls_session_t session,
				     gnutls_handshake_description_t type,
				     unsigned int direction, size_t offset,
				     size_t length)
{
	struct handshake_transcript_st *record;
	const uint8_t *data;
	int ret;

	ret = transcript_ensure(session);
	if (ret < 0)
		return ret;

	record = transcript_get(session);
	if (offset != record->snapshot.length ||
	    offset > session->internals.handshake_hash_buffer.length ||
	    length > session->internals.handshake_hash_buffer.length - offset)
		return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);

	ret = transcript_grow(record);
	if (ret < 0)
		return ret;

	data = session->internals.handshake_hash_buffer.data;
	if (length > 0 && data == NULL)
		return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);
	if (length > 0)
		data += offset;

	ret = _gnutls_buffer_append_data(&record->snapshot, data, length);
	if (ret < 0)
		return gnutls_assert_val(ret);

	record->messages[record->messages_seen].offset = offset;
	record->messages[record->messages_seen].length = length;
	record->messages[record->messages_seen].type = type;
	record->messages[record->messages_seen].direction = direction;
	record->messages_seen++;

	record->digest_size = 0;
	record->comparison_result = GNUTLS_HANDSHAKE_TRANSCRIPT_UNCHECKED;
	record->finalized = false;
	record->mismatch_message = 0;
	record->mismatch_offset = 0;
	record->mismatch_type = GNUTLS_HANDSHAKE_HELLO_REQUEST;

	return 0;
}

int _gnutls_handshake_transcript_truncate(gnutls_session_t session,
					  size_t length)
{
	struct handshake_transcript_st *record = transcript_get(session);
	unsigned int i, kept = 0;
	size_t expected = 0;

	if (record == NULL)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	if (length > record->snapshot.length)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	for (i = 0; i < record->messages_seen; i++) {
		handshake_transcript_message_st *message = &record->messages[i];
		size_t end = message->offset + message->length;

		if (end > length)
			break;
		if (message->offset < expected)
			return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);

		record->messages[kept++] = *message;
		expected = end;
	}

	if (expected != length)
		return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);

	record->messages_seen = kept;
	record->snapshot.length = length;

	record->digest_size = 0;
	record->comparison_result = GNUTLS_HANDSHAKE_TRANSCRIPT_UNCHECKED;
	record->finalized = false;
	return 0;
}

static size_t transcript_first_byte_mismatch(const uint8_t *a, const uint8_t *b,
					      size_t length)
{
	size_t i;

	for (i = 0; i < length; i++) {
		if (a[i] != b[i])
			return i;
	}
	return length;
}

static void transcript_set_mismatch(struct handshake_transcript_st *record,
				    unsigned int message, size_t offset,
				    gnutls_handshake_description_t type)
{
	record->mismatch_message = message;
	record->mismatch_offset = offset;
	record->mismatch_type = type;
}

static void transcript_locate_mismatch(struct handshake_transcript_st *record,
				       size_t offset)
{
	unsigned int i;
	gnutls_handshake_description_t type = GNUTLS_HANDSHAKE_HELLO_REQUEST;
	unsigned int message = record->messages_seen;

	for (i = 0; i < record->messages_seen; i++) {
		size_t end = record->messages[i].offset +
			     record->messages[i].length;

		type = record->messages[i].type;
		if (offset < end || (record->messages[i].length == 0 &&
				     offset == record->messages[i].offset)) {
			message = i;
			break;
		}
	}

	transcript_set_mismatch(record, message, offset, type);
}

static int transcript_message_desc(const uint8_t *data, size_t length,
				   gnutls_handshake_description_t type,
				   transcript_message_desc_st *desc)
{
	int ret;

	if (length > UINT32_MAX)
		return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);

	ret = _gnutls_hash_fast(TRANSCRIPT_DIGEST, data, length, desc->digest);
	if (ret < 0)
		return gnutls_assert_val(ret);

	desc->type = type;
	desc->length = length;
	return 0;
}

static int transcript_parse_actual(const uint8_t *data, size_t length,
				   bool dtls,
				   transcript_message_desc_st **out,
				   unsigned int *out_count)
{
	transcript_message_desc_st *messages;
	size_t pos = 0;
	unsigned int count = 0;
	unsigned int alloc;
	size_t header_size = dtls ? DTLS_HANDSHAKE_HEADER_SIZE :
				   TLS_HANDSHAKE_HEADER_SIZE;
	int ret;

	if (length == 0) {
		*out = NULL;
		*out_count = 0;
		return 0;
	}

	alloc = 8;
	messages = gnutls_calloc(alloc, sizeof(*messages));
	if (messages == NULL)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	while (pos + header_size <= length) {
		size_t body_length = _gnutls_read_uint24(&data[pos + 1]);
		size_t message_length = header_size + body_length;

		if (message_length > length - pos)
			break;

		if (count >= alloc) {
			transcript_message_desc_st *tmp;

			if (alloc > UINT_MAX / 2) {
				ret = GNUTLS_E_MEMORY_ERROR;
				goto cleanup;
			}
			alloc *= 2;
			tmp = gnutls_realloc(messages,
					     alloc * sizeof(*messages));
			if (tmp == NULL) {
				ret = GNUTLS_E_MEMORY_ERROR;
				goto cleanup;
			}
			messages = tmp;
		}

		ret = transcript_message_desc(
			&data[pos], message_length,
			(gnutls_handshake_description_t)data[pos],
			&messages[count]);
		if (ret < 0)
			goto cleanup;

		count++;
		pos += message_length;
	}

	if (pos != length) {
		ret = GNUTLS_E_UNEXPECTED_PACKET_LENGTH;
		goto cleanup;
	}

	*out = messages;
	*out_count = count;
	return 0;

cleanup:
	gnutls_free(messages);
	return gnutls_assert_val(ret);
}

static int transcript_build_expected(struct handshake_transcript_st *record,
				     transcript_message_desc_st **out)
{
	transcript_message_desc_st *messages;
	unsigned int i;
	int ret;

	if (record->messages_seen == 0) {
		*out = NULL;
		return 0;
	}

	messages = gnutls_calloc(record->messages_seen, sizeof(*messages));
	if (messages == NULL)
		return gnutls_assert_val(GNUTLS_E_MEMORY_ERROR);

	for (i = 0; i < record->messages_seen; i++) {
		handshake_transcript_message_st *message = &record->messages[i];
		const uint8_t *slice;

		if (message->offset > record->snapshot.length ||
		    message->length >
			    record->snapshot.length - message->offset) {
			gnutls_free(messages);
			return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);
		}

		slice = record->snapshot.data;
		if (message->length > 0)
			slice += message->offset;
		ret = transcript_message_desc(slice, message->length,
					      message->type, &messages[i]);
		if (ret < 0) {
			gnutls_free(messages);
			return ret;
		}
	}

	*out = messages;
	return 0;
}

static gnutls_handshake_transcript_status_t
transcript_classify(gnutls_session_t session,
		    struct handshake_transcript_st *record, size_t actual_length,
		    size_t first_mismatch)
{
	transcript_message_desc_st *expected = NULL;
	transcript_message_desc_st *actual = NULL;
	bool *matched = NULL;
	bool *actual_matched = NULL;
	unsigned int actual_count = 0;
	unsigned int expected_count = record->messages_seen;
	unsigned int matches = 0;
	unsigned int i, j;
	bool reordered = false;
	bool dtls;
	const version_entry_st *vers = get_version(session);
	gnutls_handshake_transcript_status_t status =
		GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_CONTENT;
	int ret;

	if (actual_length < record->snapshot.length) {
		status = GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_MISSING;
		goto finish;
	}
	if (actual_length > record->snapshot.length) {
		status = GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DUPLICATE;
		goto finish;
	}

	if (vers != NULL && vers->id == GNUTLS_DTLS0_9)
		goto finish;
	dtls = IS_DTLS(session);

	ret = transcript_build_expected(record, &expected);
	if (ret < 0)
		goto finish;

	ret = transcript_parse_actual(
		session->internals.handshake_hash_buffer.data, actual_length,
		dtls, &actual, &actual_count);
	if (ret < 0)
		goto finish;

	matched = gnutls_calloc(expected_count, sizeof(*matched));
	if (matched == NULL)
		goto finish;
	actual_matched = gnutls_calloc(actual_count, sizeof(*actual_matched));
	if (actual_matched == NULL)
		goto finish;

	for (j = 0; j < actual_count; j++) {
		for (i = 0; i < expected_count; i++) {
			if (matched[i])
				continue;
			if (expected[i].type != actual[j].type ||
			    expected[i].length != actual[j].length)
				continue;
			if (!memeq(expected[i].digest, actual[j].digest,
				   TRANSCRIPT_DIGEST_SIZE))
				continue;

			matched[i] = true;
			actual_matched[j] = true;
			matches++;
			if (i != j)
				reordered = true;
			break;
		}
	}

	if (actual_count > expected_count)
		status = GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DUPLICATE;
	else if (actual_count < expected_count)
		status = GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_MISSING;
	else if (matches == expected_count &&
		 matches == actual_count && reordered)
		status = GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_REORDER;
	else if (matches < expected_count) {
		bool all_duplicates = true;
		bool found_duplicate = false;

		for (j = 0; j < actual_count; j++) {
			bool known = false;

			if (actual_matched[j])
				continue;
			for (i = 0; i < expected_count; i++) {
				if (expected[i].type == actual[j].type &&
				    expected[i].length == actual[j].length &&
				    memeq(expected[i].digest, actual[j].digest,
					  TRANSCRIPT_DIGEST_SIZE)) {
					known = true;
					found_duplicate = true;
					break;
				}
			}
			if (!known)
				all_duplicates = false;
		}
		if (found_duplicate && all_duplicates)
			status = GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DUPLICATE;
	}

finish:
	gnutls_free(actual_matched);
	gnutls_free(matched);
	gnutls_free(actual);
	gnutls_free(expected);

	transcript_locate_mismatch(
		record, MIN(first_mismatch, record->snapshot.length));
	return status;
}

int _gnutls_handshake_transcript_validate(gnutls_session_t session)
{
	struct handshake_transcript_st *record = transcript_get(session);
	uint8_t expected_digest[TRANSCRIPT_DIGEST_SIZE];
	uint8_t actual_digest[TRANSCRIPT_DIGEST_SIZE];
	size_t actual_length;
	size_t first_mismatch;
	gnutls_handshake_transcript_status_t status;
	int ret;

	if (record == NULL)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	actual_length = session->internals.handshake_hash_buffer.length;
	record->finalized = false;

	if (record->digest_size != 0 &&
	    record->digest_size != TRANSCRIPT_DIGEST_SIZE) {
		record->comparison_result =
			GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DIGEST_LENGTH;
		_gnutls_audit_log(
			session,
			"HSK transcript check: handshake=%llu seen=%u digest_len=%u result=%s\n",
			(unsigned long long)record->handshake,
			record->messages_seen, record->digest_size,
			transcript_status_str(record->comparison_result));
		return gnutls_assert_val(GNUTLS_E_ERROR_IN_FINISHED_PACKET);
	}

	ret = _gnutls_hash_fast(TRANSCRIPT_DIGEST, record->snapshot.data,
				record->snapshot.length, expected_digest);
	if (ret < 0)
		return gnutls_assert_val(ret);

	ret = _gnutls_hash_fast(TRANSCRIPT_DIGEST,
				session->internals.handshake_hash_buffer.data,
				actual_length, actual_digest);
	if (ret < 0)
		return gnutls_assert_val(ret);

	record->digest_size = TRANSCRIPT_DIGEST_SIZE;

	first_mismatch = transcript_first_byte_mismatch(
		record->snapshot.data,
		session->internals.handshake_hash_buffer.data,
		MIN(record->snapshot.length, actual_length));

	if (actual_length == record->snapshot.length &&
	    first_mismatch == actual_length &&
	    memeq(expected_digest, actual_digest, TRANSCRIPT_DIGEST_SIZE)) {
		record->comparison_result = GNUTLS_HANDSHAKE_TRANSCRIPT_MATCH;
		record->finalized = true;
		record->mismatch_message = 0;
		record->mismatch_offset = 0;
		record->mismatch_type = GNUTLS_HANDSHAKE_HELLO_REQUEST;
		return 0;
	}

	status = transcript_classify(session, record, actual_length,
				     first_mismatch);
	record->comparison_result = status;

	_gnutls_audit_log(
		session,
		"HSK transcript check: handshake=%llu seen=%u bytes=%u actual=%u digest_len=%u result=%s mismatch_message=%u offset=%u type=%s\n",
		(unsigned long long)record->handshake, record->messages_seen,
		(unsigned int)record->snapshot.length, (unsigned int)actual_length,
		record->digest_size, transcript_status_str(status),
		record->mismatch_message, record->mismatch_offset,
		_gnutls_handshake2str(record->mismatch_type));

	return gnutls_assert_val(GNUTLS_E_ERROR_IN_FINISHED_PACKET);
}

void _gnutls_handshake_transcript_mark_mismatch(
	gnutls_session_t session, gnutls_handshake_transcript_status_t status)
{
	struct handshake_transcript_st *record = transcript_get(session);
	unsigned int message = 0;
	size_t offset = 0;
	gnutls_handshake_description_t type = GNUTLS_HANDSHAKE_HELLO_REQUEST;

	if (record == NULL)
		return;

	if (record->messages_seen > 0) {
		message = record->messages_seen - 1;
		offset = record->messages[message].offset;
		type = record->messages[message].type;
	}

	record->comparison_result = status;
	record->finalized = false;
	transcript_set_mismatch(record, message, offset, type);
}

static int transcript_fill_info(struct handshake_transcript_st *record,
				gnutls_handshake_transcript_info_t *info)
{
	int ret;

	memset(info, 0, sizeof(*info));
	info->handshake = (unsigned int)record->handshake;
	info->seen_messages = record->messages_seen;
	info->seen_bytes = (unsigned int)record->snapshot.length;
	info->digest_algorithm = TRANSCRIPT_DIGEST;

	ret = _gnutls_hash_fast(TRANSCRIPT_DIGEST, record->snapshot.data,
				record->snapshot.length, info->digest);
	if (ret < 0)
		return gnutls_assert_val(ret);
	info->digest_size = TRANSCRIPT_DIGEST_SIZE;

	info->comparison_result = record->comparison_result;
	info->mismatch_message = record->mismatch_message;
	info->mismatch_offset = record->mismatch_offset;
	info->mismatch_type = record->mismatch_type;
	return 0;
}

/**
 * gnutls_session_get_handshake_transcript_info:
 * @session: is a #gnutls_session_t type.
 * @info: the location to store the transcript record.
 *
 * Returns the current handshake transcript record. The digest covers every
 * handshake byte observed by this endpoint, including handshake headers and
 * the Finished messages. The record also contains the number of messages
 * seen and the result of the last transcript comparison.
 *
 * Returns: %GNUTLS_E_SUCCESS on success, %GNUTLS_E_INVALID_REQUEST if no
 * transcript has been recorded, or a negative error code on failure.
 *
 * Since: 3.8.15
 **/
int gnutls_session_get_handshake_transcript_info(
	gnutls_session_t session, gnutls_handshake_transcript_info_t *info)
{
	struct handshake_transcript_st *record;

	if (session == NULL || info == NULL)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	record = transcript_get(session);
	if (record == NULL || record->handshake == 0)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	return transcript_fill_info(record, info);
}

/**
 * gnutls_session_verify_handshake_transcript:
 * @session: is a #gnutls_session_t type.
 * @expected_digest: the transcript digest received from the peer or another
 *   out-of-band source.
 * @info: the location to store the comparison record, or %NULL.
 *
 * Compares the local handshake transcript with @expected_digest. The digest
 * must be a %GNUTLS_DIG_SHA256 digest and must be exactly
 * %GNUTLS_HANDSHAKE_TRANSCRIPT_DIGEST_SIZE bytes long. On a mismatch, @info
 * (when non-NULL) identifies the first differing message, byte offset, and
 * handshake message type.
 *
 * Returns: %GNUTLS_E_SUCCESS if the digests match,
 * %GNUTLS_E_UNEXPECTED_PACKET_LENGTH if @expected_digest has an invalid
 * length, %GNUTLS_E_ERROR_IN_FINISHED_PACKET if the digests differ, or
 * another negative error code.
 *
 * Since: 3.8.15
 **/
int gnutls_session_verify_handshake_transcript(
	gnutls_session_t session, const gnutls_datum_t *expected_digest,
	gnutls_handshake_transcript_info_t *info)
{
	struct handshake_transcript_st *record;
	gnutls_handshake_transcript_info_t local_info;
	int ret;

	if (session == NULL)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	record = transcript_get(session);
	if (record == NULL || record->handshake == 0)
		return gnutls_assert_val(GNUTLS_E_INVALID_REQUEST);

	if (expected_digest == NULL || expected_digest->data == NULL ||
	    expected_digest->size != TRANSCRIPT_DIGEST_SIZE) {
		record->comparison_result =
			GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_DIGEST_LENGTH;
		ret = transcript_fill_info(record, &local_info);
		if (ret < 0)
			return ret;
		if (info != NULL)
			*info = local_info;
		return gnutls_assert_val(GNUTLS_E_UNEXPECTED_PACKET_LENGTH);
	}

	if (!record->finalized) {
		ret = _gnutls_handshake_transcript_validate(session);
		if (ret < 0) {
			if (info != NULL && transcript_fill_info(record, info) < 0)
				return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);
			return ret;
		}
	}

	ret = transcript_fill_info(record, &local_info);
	if (ret < 0)
		return ret;

	if (gnutls_memcmp(local_info.digest, expected_digest->data,
			  TRANSCRIPT_DIGEST_SIZE) != 0) {
		record->comparison_result =
			GNUTLS_HANDSHAKE_TRANSCRIPT_MISMATCH_CONTENT;
		if (info != NULL && transcript_fill_info(record, info) < 0)
			return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);
		return gnutls_assert_val(GNUTLS_E_ERROR_IN_FINISHED_PACKET);
	}

	record->comparison_result = GNUTLS_HANDSHAKE_TRANSCRIPT_MATCH;
	if (info != NULL && transcript_fill_info(record, info) < 0)
		return gnutls_assert_val(GNUTLS_E_INTERNAL_ERROR);

	return 0;
}
