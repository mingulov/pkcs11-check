/* A small module with one HOTP key that counts for itself (test infrastructure only, POSIX).
 *
 * The key and its counter are in the file that OTP_FIXTURE_FILE names, so that several
 * processes share them. OTP_FIXTURE_FAULT:
 *   (none)     each password takes the next counter under a lock
 *   unlocked   the counter is read and written without a lock
 *   cached     a process reads the counter once and keeps its own one
 * C_Sign gives the structure of PKCS#11 v3.2, 6.53.7.1, for a key with 6, 7 or 8 digits.
 * Not shipped provider content and not a reference implementation.
 */
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <unistd.h>

#include "pkcs11.h"

#define KEY 7
#define SESSIONS 16

typedef struct {
    uint64_t counter;
    CK_ULONG used, size, label_size, digits, need;
    unsigned char value[64], label[64];
} Kept;

static CK_ULONG sessions, signing[SESSIONS];
static int found, own_is_known;
static uint64_t own;

static int fault_is(const char *name) {
    const char *fault = getenv("OTP_FIXTURE_FAULT");
    return fault != NULL && strcmp(fault, name) == 0;
}

/* -- the file */

static int begin(Kept *kept, int lock) {
    const char *path = getenv("OTP_FIXTURE_FILE");
    int file = path != NULL ? open(path, O_RDWR | O_CREAT, 0600) : -1;
    memset(kept, 0, sizeof *kept);
    if (file < 0) return -1;
    if (lock) flock(file, LOCK_EX);
    if (pread(file, kept, sizeof *kept, 0) != (ssize_t)sizeof *kept) memset(kept, 0, sizeof *kept);
    return file;
}

static void end(int file, const Kept *changed) {
    if (changed != NULL && pwrite(file, changed, sizeof *changed, 0) < 0) abort();
    close(file); /* ends the lock too */
}

static CK_RV next_counter(Kept *kept, uint64_t *counter) {
    int unlocked = fault_is("unlocked"), file = begin(kept, !unlocked);
    if (file < 0) return CKR_DEVICE_ERROR;
    if (fault_is("cached")) {
        if (!own_is_known) own = kept->counter;
        own_is_known = 1;
        *counter = own++;
        end(file, NULL);
        return CKR_OK;
    }
    *counter = kept->counter++;
    if (unlocked) usleep(200);
    end(file, kept);
    return CKR_OK;
}

/* -- RFC 4226 */

static uint32_t turn(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

static void sha1(const unsigned char *data, size_t size, unsigned char out[20]) {
    uint32_t h[5] = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}, w[80];
    unsigned char padded[192] = {0}; /* at most 64 + 64 bytes come in */
    size_t blocks = (size + 8) / 64 + 1;
    memcpy(padded, data, size);
    padded[size] = 0x80;
    for (int i = 0; i < 8; i++) padded[blocks * 64 - 1 - i] = (unsigned char)((uint64_t)size * 8 >> (8 * i));
    for (size_t block = 0; block < blocks; block++) {
        const unsigned char *p = padded + 64 * block;
        for (int i = 0; i < 16; i++)
            w[i] = (uint32_t)p[4 * i] << 24 | (uint32_t)p[4 * i + 1] << 16 | (uint32_t)p[4 * i + 2] << 8 | p[4 * i + 3];
        for (int i = 16; i < 80; i++) w[i] = turn(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
            uint32_t k = i < 20 ? 0x5A827999 : i < 40 ? 0x6ED9EBA1 : i < 60 ? 0x8F1BBCDC : 0xCA62C1D6;
            uint32_t t = turn(a, 5) + f + e + k + w[i];
            e = d, d = c, c = turn(b, 30), b = a, a = t;
        }
        h[0] += a, h[1] += b, h[2] += c, h[3] += d, h[4] += e;
    }
    for (int i = 0; i < 20; i++) out[i] = (unsigned char)(h[i / 4] >> (24 - 8 * (i % 4)));
}

static void hotp(const Kept *kept, uint64_t counter, char *digits) {
    unsigned char inner[72], outer[84], mac[20];
    memset(inner, 0x36, 64), memset(outer, 0x5C, 64);
    for (CK_ULONG i = 0; i < kept->size; i++) inner[i] ^= kept->value[i], outer[i] ^= kept->value[i];
    for (int i = 0; i < 8; i++) inner[64 + i] = (unsigned char)(counter >> (56 - 8 * i));
    sha1(inner, sizeof inner, outer + 64);
    sha1(outer, sizeof outer, mac);
    const unsigned char *at = mac + (mac[19] & 15);
    uint32_t number = (uint32_t)(at[0] & 127) << 24 | (uint32_t)at[1] << 16 | (uint32_t)at[2] << 8 | at[3];
    for (CK_ULONG i = kept->digits; i-- > 0; number /= 10) digits[i] = (char)('0' + number % 10);
}

/* -- PKCS#11 */

static CK_RV not_supported(void) { return CKR_FUNCTION_NOT_SUPPORTED; }

static CK_RV initialize(CK_VOID_PTR args) { (void)args; return CKR_OK; }

static CK_RV finalize(CK_VOID_PTR args) {
    (void)args;
    sessions = 0, own_is_known = 0;
    return CKR_OK;
}

static CK_RV get_info(CK_INFO_PTR info) {
    memset(info, ' ', sizeof *info);
    info->cryptokiVersion.major = 2, info->cryptokiVersion.minor = 40;
    info->libraryVersion.major = 1, info->libraryVersion.minor = 0, info->flags = 0;
    return CKR_OK;
}

static CK_RV slot_list(CK_BBOOL present, CK_SLOT_ID_PTR slots, CK_ULONG_PTR count) {
    (void)present;
    if (slots != NULL && *count < 1) return CKR_BUFFER_TOO_SMALL;
    if (slots != NULL) slots[0] = 0;
    *count = 1;
    return CKR_OK;
}

static CK_RV slot_info(CK_SLOT_ID slot, CK_SLOT_INFO_PTR info) {
    (void)slot;
    memset(info, ' ', sizeof *info);
    info->flags = CKF_TOKEN_PRESENT;
    return CKR_OK;
}

static CK_RV token_info(CK_SLOT_ID slot, CK_TOKEN_INFO_PTR info) {
    (void)slot;
    memset(info, 0, sizeof *info);
    memset(info->label, ' ', sizeof info->label);
    info->flags = CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED | CKF_LOGIN_REQUIRED;
    info->ulMaxPinLen = 32, info->ulMinPinLen = 4;
    return CKR_OK;
}

static CK_RV mechanism_list(CK_SLOT_ID slot, CK_MECHANISM_TYPE_PTR list, CK_ULONG_PTR count) {
    (void)slot;
    if (list != NULL && *count < 1) return CKR_BUFFER_TOO_SMALL;
    if (list != NULL) list[0] = CKM_HOTP;
    *count = 1;
    return CKR_OK;
}

static CK_RV mechanism_info(CK_SLOT_ID slot, CK_MECHANISM_TYPE mechanism, CK_MECHANISM_INFO_PTR info) {
    (void)slot;
    if (mechanism != CKM_HOTP) return CKR_MECHANISM_INVALID;
    info->ulMinKeySize = 16, info->ulMaxKeySize = 64, info->flags = CKF_SIGN;
    return CKR_OK;
}

static CK_RV open_session(CK_SLOT_ID slot, CK_FLAGS flags, CK_VOID_PTR application, CK_NOTIFY notify,
                          CK_SESSION_HANDLE_PTR session) {
    (void)slot, (void)flags, (void)application, (void)notify;
    if (sessions + 1 >= SESSIONS) return CKR_SESSION_COUNT;
    *session = ++sessions;
    signing[*session] = 0;
    return CKR_OK;
}

static CK_RV session_call(CK_SESSION_HANDLE session) { (void)session; return CKR_OK; }

static CK_RV login(CK_SESSION_HANDLE session, CK_USER_TYPE user, CK_UTF8CHAR_PTR pin, CK_ULONG size) {
    (void)session, (void)user, (void)pin, (void)size;
    return CKR_OK;
}

static CK_RV create(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR attrs, CK_ULONG count, CK_OBJECT_HANDLE_PTR key) {
    Kept kept;
    int file = begin(&kept, 1);
    (void)session;
    if (file < 0) return CKR_DEVICE_ERROR;
    memset(&kept, 0, sizeof kept);
    kept.used = 1, kept.digits = 6, kept.need = CK_OTP_PARAM_OPTIONAL;
    for (CK_ULONG i = 0; i < count; i++) {
        const unsigned char *data = attrs[i].pValue;
        CK_ULONG size = attrs[i].ulValueLen;
        if (attrs[i].type == CKA_VALUE && size <= 64) memcpy(kept.value, data, kept.size = size);
        if (attrs[i].type == CKA_LABEL && size <= 64) memcpy(kept.label, data, kept.label_size = size);
        if (attrs[i].type == CKA_OTP_LENGTH) memcpy(&kept.digits, data, sizeof kept.digits);
        if (attrs[i].type == CKA_OTP_COUNTER_REQUIREMENT) memcpy(&kept.need, data, sizeof kept.need);
        for (CK_ULONG j = 0; attrs[i].type == CKA_OTP_COUNTER && j < size; j++)
            kept.counter = kept.counter << 8 | data[j];
    }
    own_is_known = 0;
    end(file, &kept);
    *key = KEY;
    return CKR_OK;
}

static CK_RV destroy(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key) {
    Kept kept;
    int file = begin(&kept, 1);
    CK_ULONG used = kept.used;
    (void)session;
    if (file < 0) return CKR_DEVICE_ERROR;
    memset(&kept, 0, sizeof kept);
    end(file, &kept);
    return used && key == KEY ? CKR_OK : CKR_OBJECT_HANDLE_INVALID;
}

static CK_RV get_attributes(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key, CK_ATTRIBUTE_PTR attrs, CK_ULONG count) {
    Kept kept;
    CK_RV rv = CKR_OK;
    unsigned char counter[8];
    CK_OBJECT_CLASS kind = CKO_OTP_KEY;
    int file = begin(&kept, 1);
    (void)session;
    if (file < 0) return CKR_DEVICE_ERROR;
    end(file, NULL);
    if (key != KEY || !kept.used) return CKR_OBJECT_HANDLE_INVALID;
    for (int i = 0; i < 8; i++) counter[i] = (unsigned char)(kept.counter >> (56 - 8 * i));
    for (CK_ULONG i = 0; i < count; i++) {
        const void *data = NULL;
        CK_ULONG size = sizeof(CK_ULONG);
        switch (attrs[i].type) {
        case CKA_CLASS: data = &kind; break;
        case CKA_LABEL: data = kept.label, size = kept.label_size; break;
        case CKA_OTP_LENGTH: data = &kept.digits; break;
        case CKA_OTP_COUNTER_REQUIREMENT: data = &kept.need; break;
        case CKA_OTP_COUNTER: data = counter, size = 8; break;
        default: break;
        }
        if (data == NULL || (attrs[i].pValue != NULL && attrs[i].ulValueLen < size)) {
            attrs[i].ulValueLen = CK_UNAVAILABLE_INFORMATION;
            rv = data == NULL ? CKR_ATTRIBUTE_TYPE_INVALID : CKR_BUFFER_TOO_SMALL;
            continue;
        }
        if (attrs[i].pValue != NULL) memcpy(attrs[i].pValue, data, size);
        attrs[i].ulValueLen = size;
    }
    return rv;
}

static CK_RV find_init(CK_SESSION_HANDLE session, CK_ATTRIBUTE_PTR attrs, CK_ULONG count) {
    Kept kept;
    int file = begin(&kept, 1);
    (void)session;
    if (file < 0) return CKR_DEVICE_ERROR;
    end(file, NULL);
    found = kept.used != 0;
    for (CK_ULONG i = 0; i < count; i++)
        if (attrs[i].type == CKA_LABEL &&
            (attrs[i].ulValueLen != kept.label_size || memcmp(attrs[i].pValue, kept.label, kept.label_size)))
            found = 0;
    return CKR_OK;
}

static CK_RV find(CK_SESSION_HANDLE session, CK_OBJECT_HANDLE_PTR keys, CK_ULONG room, CK_ULONG_PTR count) {
    (void)session;
    *count = found && room ? 1 : 0;
    if (*count) keys[0] = KEY, found = 0;
    return CKR_OK;
}

static CK_RV sign_init(CK_SESSION_HANDLE session, CK_MECHANISM_PTR mechanism, CK_OBJECT_HANDLE key) {
    if (key != KEY) return CKR_KEY_HANDLE_INVALID;
    if (mechanism->mechanism != CKM_HOTP) return CKR_MECHANISM_INVALID;
    if (((CK_OTP_PARAMS_PTR)mechanism->pParameter)->ulCount) return CKR_MECHANISM_PARAM_INVALID;
    signing[session] = 1;
    return CKR_OK;
}

static CK_RV sign(CK_SESSION_HANDLE session, CK_BYTE_PTR data, CK_ULONG size, CK_BYTE_PTR out, CK_ULONG_PTR room) {
    struct { CK_OTP_SIGNATURE_INFO info; CK_OTP_PARAM entry; char digits[8]; } *made = (void *)out;
    Kept kept;
    uint64_t counter;
    (void)data, (void)size;
    if (!signing[session]) return CKR_OPERATION_NOT_INITIALIZED;
    if (out != NULL && *room < sizeof *made) return CKR_BUFFER_TOO_SMALL;
    *room = sizeof *made;
    if (out == NULL) return CKR_OK;
    signing[session] = 0;
    CK_RV rv = next_counter(&kept, &counter);
    if (rv != CKR_OK) return rv;
    made->info.pParams = &made->entry, made->info.ulCount = 1;
    made->entry.type = CK_OTP_VALUE, made->entry.pValue = made->digits, made->entry.ulValueLen = kept.digits;
    hotp(&kept, counter, made->digits);
    return CKR_OK;
}

static CK_FUNCTION_LIST functions;

CK_RV C_GetFunctionList(CK_FUNCTION_LIST_PTR_PTR list) {
    CK_C_Initialize *each = (CK_C_Initialize *)&functions.C_Initialize;
    for (; (char *)each < (char *)(&functions + 1); each++) *each = (CK_C_Initialize)not_supported;
    functions.version.major = 2, functions.version.minor = 40;
    functions.C_Initialize = initialize, functions.C_Finalize = finalize;
    functions.C_GetInfo = get_info, functions.C_GetFunctionList = C_GetFunctionList;
    functions.C_GetSlotList = slot_list, functions.C_GetSlotInfo = slot_info;
    functions.C_GetTokenInfo = token_info, functions.C_GetMechanismList = mechanism_list;
    functions.C_GetMechanismInfo = mechanism_info, functions.C_OpenSession = open_session;
    functions.C_CloseSession = session_call, functions.C_Login = login, functions.C_Logout = session_call;
    functions.C_CreateObject = create, functions.C_DestroyObject = destroy;
    functions.C_GetAttributeValue = get_attributes, functions.C_FindObjectsInit = find_init;
    functions.C_FindObjects = find, functions.C_FindObjectsFinal = session_call;
    functions.C_SignInit = sign_init, functions.C_Sign = sign;
    *list = &functions;
    return CKR_OK;
}
