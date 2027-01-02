#include "appfixup.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <choma/MachO.h>
#include <choma/CSBlob.h>
#include <choma/CodeDirectory.h>
#include <choma/Entitlements.h>
#include <choma/MachOLoadCommand.h>
#include <choma/MemoryStream.h>
#include <libkern/OSByteOrder.h>
#include "trustcache.h"
#include "jbroot.h"

#define JBAPP_NO_CONTAINER_KEY "com.apple.private.security.no-container"

// The slots a signature can keep a code directory in: the primary one and the
// alternates that hold the same directory hashed with another algorithm.
static const uint32_t kCodeDirectorySlots[] = { CSSLOT_CODEDIRECTORY, 0x1000, 0x1001, 0x1002, 0x1003, 0x1004 };

static char *jbapp_copy_blob_contents(CS_DecodedBlob *blob)
{
	size_t blobSize = csd_blob_get_size(blob);
	if (blobSize <= sizeof(CS_GenericBlob)) return NULL;

	size_t contentsSize = blobSize - sizeof(CS_GenericBlob);
	char *contents = malloc(contentsSize + 1);
	if (!contents) return NULL;

	if (csd_blob_read(blob, sizeof(CS_GenericBlob), contentsSize, contents) != 0) {
		free(contents);
		return NULL;
	}
	contents[contentsSize] = '\0';

	return contents;
}

static const char *jbapp_find_last(const char *haystack, const char *needle)
{
	const char *found = NULL;

	for (const char *at = strstr(haystack, needle); at; at = strstr(at + 1, needle)) {
		found = at;
	}

	return found;
}

// Writes entitlements with the no-container key added to a file next to basebin,
// since the blob builders below take a path rather than a buffer. The returned
// path has to be unlinked and freed by the caller.
static char *jbapp_write_patched_entitlements(const char *xml)
{
	const char *closing = jbapp_find_last(xml, "</dict>");
	if (!closing) return NULL;

	char *path = NULL;
	if (asprintf(&path, JBROOT_PATH("/basebin/.appfixup-%d.plist"), getpid()) < 0) return NULL;

	FILE *file = fopen(path, "w");
	if (!file) {
		free(path);
		return NULL;
	}

	fwrite(xml, 1, (size_t)(closing - xml), file);
	fprintf(file, "\t<key>%s</key>\n\t<true/>\n", JBAPP_NO_CONTAINER_KEY);
	fputs(closing, file);

	bool ok = (fclose(file) == 0);
	if (!ok) {
		unlink(path);
		free(path);
		return NULL;
	}

	return path;
}

static void jbapp_enumerate_code_directories(CS_DecodedSuperBlob *superblob, void (^block)(CS_DecodedBlob *codeDirBlob))
{
	for (size_t i = 0; i < sizeof(kCodeDirectorySlots) / sizeof(*kCodeDirectorySlots); i++) {
		CS_DecodedBlob *blob = csd_superblob_find_blob(superblob, kCodeDirectorySlots[i], NULL);
		if (blob) block(blob);
	}
}

static int jbapp_replace_blob(CS_DecodedSuperBlob *superblob, uint32_t type, CS_DecodedBlob *replacement)
{
	uint32_t index = 0;
	CS_DecodedBlob *existing = csd_superblob_find_blob(superblob, type, &index);

	csd_blob_set_type(replacement, type);

	if (!existing) return csd_superblob_append_blob(superblob, replacement);

	if (csd_superblob_remove_blob(superblob, existing) != 0) return -1;
	csd_blob_free(existing);

	return csd_superblob_insert_blob_at_index(superblob, replacement, index);
}

int jbapp_ensure_no_container(const char *executablePath)
{
	CS_DecodedSuperBlob *superblob = NULL;
	CS_DecodedBlob *entitlementsBlob = NULL, *requirements = NULL, *bestCodeDirectory = NULL;
	CS_DecodedBlob *newXmlEntitlements = NULL, *newDerEntitlements = NULL;
	bool ownsXmlEntitlements = false, ownsDerEntitlements = false;
	CS_SuperBlob *encodedSuperblob = NULL;
	char *entitlements = NULL, *patchedPath = NULL;
	uint32_t originalSignatureSize = 0, signatureOffset = 0;
	uint64_t signedSize = 0, currentSize = 0;
	__block bool codeSlotsFailed = false;
	cdhash_t cdhash;
	int result = -1;

	MachO *macho = macho_init_for_writing(executablePath);
	if (!macho) return -1;

	if (macho_find_code_signature_bounds(macho, NULL, &originalSignatureSize) != 0) goto cleanup;

	encodedSuperblob = macho_read_code_signature(macho);
	if (!encodedSuperblob) goto cleanup;

	superblob = csd_superblob_decode(encodedSuperblob);
	free(encodedSuperblob);
	encodedSuperblob = NULL;
	if (!superblob) goto cleanup;

	entitlementsBlob = csd_superblob_find_blob(superblob, CSSLOT_ENTITLEMENTS, NULL);
	if (!entitlementsBlob) goto cleanup;

	entitlements = jbapp_copy_blob_contents(entitlementsBlob);
	if (!entitlements) goto cleanup;

	if (strstr(entitlements, JBAPP_NO_CONTAINER_KEY)) {
		result = JBAPP_FIXUP_UNCHANGED;
		goto cleanup;
	}

	patchedPath = jbapp_write_patched_entitlements(entitlements);
	if (!patchedPath) goto cleanup;

	newXmlEntitlements = create_xml_entitlements_blob(patchedPath);
	newDerEntitlements = create_der_entitlements_blob(patchedPath);
	if (!newXmlEntitlements || !newDerEntitlements) goto cleanup;
	ownsXmlEntitlements = true;
	ownsDerEntitlements = true;

	if (jbapp_replace_blob(superblob, CSSLOT_ENTITLEMENTS, newXmlEntitlements) != 0) goto cleanup;
	ownsXmlEntitlements = false;

	if (jbapp_replace_blob(superblob, CSSLOT_DER_ENTITLEMENTS, newDerEntitlements) != 0) goto cleanup;
	ownsDerEntitlements = false;

	requirements = csd_superblob_find_blob(superblob, CSSLOT_REQUIREMENTS, NULL);
	jbapp_enumerate_code_directories(superblob, ^(CS_DecodedBlob *codeDirBlob) {
		csd_code_directory_update_special_slots(codeDirBlob, newXmlEntitlements, newDerEntitlements, requirements);
	});

	// The load commands have to be resized before the code slots are hashed,
	// because they sit in the first page the code directory covers.
	encodedSuperblob = csd_superblob_encode(superblob);
	if (!encodedSuperblob) goto cleanup;

	if (update_load_commands_for_coretrust_bypass(macho, encodedSuperblob, originalSignatureSize) != 0) goto cleanup;
	free(encodedSuperblob);
	encodedSuperblob = NULL;

	jbapp_enumerate_code_directories(superblob, ^(CS_DecodedBlob *codeDirBlob) {
		if (csd_code_directory_update_code_slots(codeDirBlob, macho) != 0) codeSlotsFailed = true;
	});
	if (codeSlotsFailed) goto cleanup;

	encodedSuperblob = csd_superblob_encode(superblob);
	if (!encodedSuperblob) goto cleanup;

	if (macho_replace_code_signature(macho, encodedSuperblob) != 0) goto cleanup;

	// That call pads the file out to where the old signature ended. Anything
	// past the signature fails strict validation, so the tail goes away.
	if (macho_find_code_signature_bounds(macho, &signatureOffset, NULL) != 0) goto cleanup;

	signedSize = (uint64_t)signatureOffset + OSSwapBigToHostInt32(encodedSuperblob->length);
	currentSize = memory_stream_get_size(macho_get_stream(macho));
	if (currentSize > signedSize) {
		if (memory_stream_trim(macho_get_stream(macho), 0, currentSize - signedSize) != 0) goto cleanup;
	}

	bestCodeDirectory = csd_superblob_find_best_code_directory(superblob);
	if (!bestCodeDirectory) goto cleanup;

	if (csd_code_directory_calculate_hash(bestCodeDirectory, &cdhash) != 0) goto cleanup;

	jb_trustcache_add_cdhashes(&cdhash, 1);
	result = JBAPP_FIXUP_APPLIED;

cleanup:
	if (ownsXmlEntitlements) csd_blob_free(newXmlEntitlements);
	if (ownsDerEntitlements) csd_blob_free(newDerEntitlements);
	if (patchedPath) {
		unlink(patchedPath);
		free(patchedPath);
	}
	free(entitlements);
	free(encodedSuperblob);
	if (superblob) csd_superblob_free(superblob);
	macho_free(macho);

	return result;
}
