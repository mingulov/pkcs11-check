/* QE3-minimal native contract fixture (test infrastructure only).
 *
 * A tiny hand-written PKCS#11 module with mode-selectable faults, used
 * to prove pkcs11-check native reporting distinguishes returned errors
 * from process termination. Mode comes from PKCS11_CONTRACT_FIXTURE_MODE:
 *   healthy | returned-error | abrupt | abrupt-init | hang | exit0-close | exit0-finalize
 *   | segv-close (SIGSEGV in C_CloseSession) | error-finalize (C_Finalize
 *   returns CKR_FUNCTION_FAILED) | hang-finalize | segv-exit (destructor SIGSEGV
 *   at process exit, after C_Finalize) | random (C_GenerateRandom works)
 *   | random-thread-data (and leaves data with a destructor of this module in
 *   the thread, POSIX) | random-only-once (C_Initialize fails when the module
 *   is loaded again after C_Finalize, POSIX) | random-segv-exit (as segv-exit)
 *   | random-own-thread (C_Initialize starts a thread that C_Finalize does not stop)
 *   | random-slow-own-thread (the same, but it wakes up only every 150 ms)
 *   | exit0-unload (ends the process with 0 in its destructor, POSIX)
 *   | hang-unload (its destructor never returns, POSIX)
 *   | random-signals (C_Initialize takes SIGPIPE and SIGSEGV, C_Finalize gives them back, POSIX)
 *   | random-signals-stay (the same, and C_Finalize does not give them back, POSIX)
 * PKCS11_CONTRACT_FIXTURE_LOG names a file that gets a line for each C_Initialize and
 * C_Finalize.
 * Not shipped provider content and not a reference implementation.
 */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
/* Windows PKCS#11 (pkcs11w.h) declares the API under pack(1); the
 * binding mirrors that ABI, so the fixture must too -- natural
 * alignment here makes every CK_* layout mismatch on Windows. */
#pragma pack(push, 1)
#else
#include <pthread.h>
#include <unistd.h>
#endif

#include "pkcs11.h"

#ifdef _WIN32
#pragma pack(pop)
#endif

static void pad_copy(unsigned char *dst, const char *src, size_t len) {
    memset(dst, ' ', len);
    size_t n = strlen(src);
    if (n > len) n = len;
    memcpy(dst, src, n);
}

static int mode_is(const char *name) {
    const char *mode = getenv("PKCS11_CONTRACT_FIXTURE_MODE");
    return mode != NULL && strcmp(mode, name) == 0;
}

static void log_call(const char *name) {
    const char *path = getenv("PKCS11_CONTRACT_FIXTURE_LOG");
    FILE *file = path != NULL ? fopen(path, "a") : NULL;
    if (file == NULL) return;
    fprintf(file, "%s\n", name);
    fclose(file);
}

/* Fault OUTSIDE any C_* call (destructor/exit paths): a null write is
 * fatal on both ABIs. Inside a C_* call this is NOT fatal on Windows
 * (ctypes wraps foreign calls in SEH and converts the AV to a catchable
 * OSError) -- in-call sites must use die_in_call() below. */
static void crash_now(void) {
#ifdef _WIN32
    volatile int *p = (volatile int *)0;
    *p = 0;
#else
    raise(SIGSEGV);
#endif
}

/* Fault inside a C_* call: must END the process on both ABIs. On Windows
 * ctypes wraps foreign calls in SEH and turns an access violation into
 * OSError, so a null write here is survivable (observed: 20s reconnect
 * retry, then a failed TestReport and worker completed/1). Exit with the
 * status an unhandled AV would leave. */
static void hang(void) {
#ifdef _WIN32
    for (;;) Sleep(60000);
#else
    for (;;) pause();
#endif
}

static void die_in_call(void) {
#ifdef _WIN32
    TerminateProcess(GetCurrentProcess(), 0xC0000005u);
#else
    raise(SIGSEGV);
#endif
}

#ifdef _WIN32
/* segv-exit arm for DLLs: atexit/destructor ordering at DLL unload is
 * not reliable, so the mode is also honored at process detach (the
 * armed unit child never unloads mid-run; healthy children ignore). */
/* A library may raise an error of its own and deal with it, as the delay
 * loader of Windows does with this code. That is no fault. */
static LONG WINAPI deal_with_own_error(EXCEPTION_POINTERS *info) {
    return info->ExceptionRecord->ExceptionCode == 0xC06D007Eu
        ? EXCEPTION_CONTINUE_EXECUTION : EXCEPTION_CONTINUE_SEARCH;
}

BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved) {
    char buf[32];
    (void)hinst; (void)reserved;
    if (reason == DLL_PROCESS_DETACH
        && GetEnvironmentVariableA("PKCS11_CONTRACT_FIXTURE_MODE", buf, sizeof buf) > 0
        && strcmp(buf, "random-own-error-exit") == 0) {
        void *own = AddVectoredExceptionHandler(0, deal_with_own_error);
        RaiseException(0xC06D007Eu, 0, 0, NULL);
        RemoveVectoredExceptionHandler(own);
    }
    if (reason == DLL_PROCESS_DETACH
        && GetEnvironmentVariableA("PKCS11_CONTRACT_FIXTURE_MODE", buf, sizeof buf) > 0
        && (strcmp(buf, "segv-exit") == 0 || strcmp(buf, "random-segv-exit") == 0)) {
        crash_now();
    }
    return TRUE;
}
#endif

static CK_RV not_supported(void) { return CKR_FUNCTION_NOT_SUPPORTED; }

/* B1 probe: segfault in a library destructor at process exit, i.e. after
 * C_Finalize already returned OK. Mode is read at exit time so a test can
 * arm it after preflight (preflight children must stay healthy). */
__attribute__((destructor)) static void segv_at_exit(void) {
    if (mode_is("segv-exit") || mode_is("random-segv-exit")) crash_now();
#ifndef _WIN32
    if (mode_is("exit0-unload")) _exit(0);
    if (mode_is("hang-unload")) hang();
#endif
}

/* It does not only sleep: the code of this module has to run again and again. */
static volatile unsigned long own_thread_rounds;
static unsigned int own_thread_sleeps; /* milliseconds */
#ifdef _WIN32
static DWORD WINAPI own_thread(LPVOID unused) {
    (void)unused;
    for (;;) {
        own_thread_rounds++;
        Sleep(own_thread_sleeps);
    }
}
#else
static void *own_thread(void *unused) {
    (void)unused;
    for (;;) {
        own_thread_rounds++;
        usleep(own_thread_sleeps * 1000);
    }
    return NULL;
}
#endif
static void start_own_thread(unsigned int milliseconds) {
    own_thread_sleeps = milliseconds;
#ifdef _WIN32
    HANDLE thread = CreateThread(NULL, 0, own_thread, NULL, 0, NULL);
    if (thread != NULL) CloseHandle(thread);
#else
    pthread_t thread;
    if (pthread_create(&thread, NULL, own_thread, NULL) == 0) pthread_detach(thread);
#endif
}

#ifndef _WIN32
static const int taken_signals[2] = {SIGPIPE, SIGSEGV};
static struct sigaction program_had[2];
static void on_signal(int number) { (void)number; }

static void take_signals(void) {
    struct sigaction own = {0};
    own.sa_handler = on_signal;
    for (int i = 0; i < 2; i++) sigaction(taken_signals[i], &own, &program_had[i]);
}

static void give_signals_back(void) {
    for (int i = 0; i < 2; i++) sigaction(taken_signals[i], &program_had[i], NULL);
}
#endif

CK_RV C_Initialize(CK_VOID_PTR pInitArgs) {
    (void)pInitArgs;
    log_call("C_Initialize");
    if (mode_is("abrupt-init")) die_in_call();
    if (mode_is("random-own-thread")) start_own_thread(1);
    if (mode_is("random-slow-own-thread")) start_own_thread(150);
#ifndef _WIN32
    if (mode_is("random-signals") || mode_is("random-signals-stay")) take_signals();
#endif
    if (mode_is("random-only-once") && getenv("PKCS11_CONTRACT_FIXTURE_FINALIZED")) {
        return CKR_FUNCTION_FAILED;
    }
    return CKR_OK;
}

CK_RV C_Finalize(CK_VOID_PTR pLockedLibrary) {
    (void)pLockedLibrary;
    log_call("C_Finalize");
    if (mode_is("exit0-finalize")) exit(0);
    if (mode_is("hang-finalize")) hang();
    if (mode_is("error-finalize")) return CKR_FUNCTION_FAILED;
#ifndef _WIN32
    if (mode_is("random-signals")) give_signals_back();
    setenv("PKCS11_CONTRACT_FIXTURE_FINALIZED", "1", 1);
#endif
    return CKR_OK;
}

#ifndef _WIN32
static pthread_key_t thread_key;
static pthread_once_t thread_key_once = PTHREAD_ONCE_INIT;
static void end_of_thread(void *data) { free(data); }
static void make_thread_key(void) { pthread_key_create(&thread_key, end_of_thread); }
#endif

CK_RV C_GenerateRandom(CK_SESSION_HANDLE hSession, CK_BYTE_PTR pRandomData, CK_ULONG ulRandomLen) {
    (void)hSession;
    const char *mode = getenv("PKCS11_CONTRACT_FIXTURE_MODE");
    if (mode == NULL || strncmp(mode, "random", 6) != 0) {
        return CKR_FUNCTION_NOT_SUPPORTED;
    }
    for (CK_ULONG i = 0; i < ulRandomLen; i++) pRandomData[i] = (CK_BYTE)(i * 7 + 1);
#ifndef _WIN32
    /* The fault: the key is never deleted, so the thread calls end_of_thread() when it ends,
     * also when this module is no longer in memory. */
    if (mode_is("random-thread-data")) {
        pthread_once(&thread_key_once, make_thread_key);
        if (pthread_getspecific(thread_key) == NULL) pthread_setspecific(thread_key, malloc(16));
    }
#endif
    return CKR_OK;
}

CK_RV C_GetInfo(CK_INFO_PTR pInfo) {
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->cryptokiVersion.major = 3;
    pInfo->cryptokiVersion.minor = 0;
    pad_copy(pInfo->manufacturerID, "pkcs11-check-qe3", 20);
    pad_copy(pInfo->libraryDescription, "qe3 contract fixture", 32);
    pInfo->libraryVersion.major = 0;
    pInfo->libraryVersion.minor = 1;
    return CKR_OK;
}

CK_RV C_GetSlotList(CK_BBOOL tokenPresent, CK_SLOT_ID_PTR pSlotList, CK_ULONG_PTR pulCount) {
    (void)tokenPresent;
    if (pSlotList == NULL || *pulCount < 1) {
        *pulCount = 1;
        return CKR_OK;
    }
    pSlotList[0] = 4242;
    *pulCount = 1;
    return CKR_OK;
}

CK_RV C_GetSlotInfo(CK_SLOT_ID slotID, CK_SLOT_INFO_PTR pInfo) {
    (void)slotID;
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->flags = CKF_TOKEN_PRESENT | CKF_REMOVABLE_DEVICE;
    pad_copy(pInfo->slotDescription, "qe3 slot", 32);
    pad_copy(pInfo->manufacturerID, "pkcs11-check-qe3", 20);
    pInfo->hardwareVersion.major = 1;
    pInfo->firmwareVersion.major = 1;
    return CKR_OK;
}

CK_RV C_GetTokenInfo(CK_SLOT_ID slotID, CK_TOKEN_INFO_PTR pInfo) {
    (void)slotID;
    memset(pInfo, 0, sizeof(*pInfo));
    pInfo->flags = CKF_TOKEN_INITIALIZED | CKF_USER_PIN_INITIALIZED | CKF_RNG;
    pad_copy(pInfo->label, "qe3-token", 32);
    pad_copy(pInfo->manufacturerID, "pkcs11-check-qe3", 32);
    pad_copy(pInfo->model, "qe3-model", 16);
    pad_copy(pInfo->serialNumber, "qe3serial", 16);
    pInfo->ulTotalPublicMemory = 1024;
    pInfo->ulFreePublicMemory = 1024;
    pInfo->ulTotalPrivateMemory = 1024;
    pInfo->ulFreePrivateMemory = 1024;
    pInfo->hardwareVersion.major = 1;
    pInfo->firmwareVersion.major = 1;
    pInfo->ulSessionCount = 4;
    pInfo->ulMaxSessionCount = 16;
    pInfo->utcTime[0] = '2'; pInfo->utcTime[1] = '6';
    return CKR_OK;
}

CK_RV C_OpenSession(CK_SLOT_ID slotID, CK_FLAGS flags, CK_VOID_PTR pApplication, CK_NOTIFY Notify, CK_SESSION_HANDLE_PTR phSession) {
    (void)slotID; (void)flags; (void)pApplication; (void)Notify;
    if (mode_is("abrupt")) die_in_call();
    if (mode_is("hang")) hang();
    if (mode_is("returned-error")) return CKR_FUNCTION_FAILED;
    *phSession = 1;
    return CKR_OK;
}

CK_RV C_CloseSession(CK_SESSION_HANDLE hSession) {
    (void)hSession;
    if (mode_is("exit0-close")) exit(0);
    if (mode_is("segv-close")) die_in_call();
    /* Caught-fault shape (Windows-only behavior): the AV is converted
     * to OSError by ctypes SEH, the process survives and reports a
     * failed TestReport. On POSIX this kills like segv-close. */
    if (mode_is("av-close")) crash_now();
    return CKR_OK;
}

CK_RV C_Login(CK_SESSION_HANDLE hSession, CK_USER_TYPE userType, CK_UTF8CHAR_PTR pPin, CK_ULONG ulPinLen) {
    (void)hSession; (void)userType; (void)pPin; (void)ulPinLen;
    if (mode_is("exit0-login")) exit(0);
    if (mode_is("exit7-login")) exit(7);
    return CKR_OK;
}

CK_RV C_Logout(CK_SESSION_HANDLE hSession) {
    (void)hSession;
    return CKR_OK;
}

CK_RV C_GetMechanismList(CK_SLOT_ID slotID, CK_MECHANISM_TYPE_PTR pMechanismList, CK_ULONG_PTR pulCount) {
    (void)slotID; (void)pMechanismList;
    *pulCount = 0;
    return CKR_OK;
}

static CK_FUNCTION_LIST_3_0 function_list = {
    {3, 0},
        C_Initialize,
        C_Finalize,
        C_GetInfo,
        (CK_C_GetFunctionList)not_supported,
        C_GetSlotList,
        C_GetSlotInfo,
        C_GetTokenInfo,
        C_GetMechanismList,
        (CK_C_GetMechanismInfo)not_supported,
        (CK_C_InitToken)not_supported,
        (CK_C_InitPIN)not_supported,
        (CK_C_SetPIN)not_supported,
        C_OpenSession,
        C_CloseSession,
        (CK_C_CloseAllSessions)not_supported,
        (CK_C_GetSessionInfo)not_supported,
        (CK_C_GetOperationState)not_supported,
        (CK_C_SetOperationState)not_supported,
        C_Login,
        C_Logout,
        (CK_C_CreateObject)not_supported,
        (CK_C_CopyObject)not_supported,
        (CK_C_DestroyObject)not_supported,
        (CK_C_GetObjectSize)not_supported,
        (CK_C_GetAttributeValue)not_supported,
        (CK_C_SetAttributeValue)not_supported,
        (CK_C_FindObjectsInit)not_supported,
        (CK_C_FindObjects)not_supported,
        (CK_C_FindObjectsFinal)not_supported,
        (CK_C_EncryptInit)not_supported,
        (CK_C_Encrypt)not_supported,
        (CK_C_EncryptUpdate)not_supported,
        (CK_C_EncryptFinal)not_supported,
        (CK_C_DecryptInit)not_supported,
        (CK_C_Decrypt)not_supported,
        (CK_C_DecryptUpdate)not_supported,
        (CK_C_DecryptFinal)not_supported,
        (CK_C_DigestInit)not_supported,
        (CK_C_Digest)not_supported,
        (CK_C_DigestUpdate)not_supported,
        (CK_C_DigestKey)not_supported,
        (CK_C_DigestFinal)not_supported,
        (CK_C_SignInit)not_supported,
        (CK_C_Sign)not_supported,
        (CK_C_SignUpdate)not_supported,
        (CK_C_SignFinal)not_supported,
        (CK_C_SignRecoverInit)not_supported,
        (CK_C_SignRecover)not_supported,
        (CK_C_VerifyInit)not_supported,
        (CK_C_Verify)not_supported,
        (CK_C_VerifyUpdate)not_supported,
        (CK_C_VerifyFinal)not_supported,
        (CK_C_VerifyRecoverInit)not_supported,
        (CK_C_VerifyRecover)not_supported,
        (CK_C_DigestEncryptUpdate)not_supported,
        (CK_C_DecryptDigestUpdate)not_supported,
        (CK_C_SignEncryptUpdate)not_supported,
        (CK_C_DecryptVerifyUpdate)not_supported,
        (CK_C_GenerateKey)not_supported,
        (CK_C_GenerateKeyPair)not_supported,
        (CK_C_WrapKey)not_supported,
        (CK_C_UnwrapKey)not_supported,
        (CK_C_DeriveKey)not_supported,
        (CK_C_SeedRandom)not_supported,
        C_GenerateRandom,
        (CK_C_GetFunctionStatus)not_supported,
        (CK_C_CancelFunction)not_supported,
        (CK_C_WaitForSlotEvent)not_supported,
        (CK_C_GetInterfaceList)not_supported,
        (CK_C_GetInterface)not_supported,
        (CK_C_LoginUser)not_supported,
        (CK_C_SessionCancel)not_supported,
        (CK_C_MessageEncryptInit)not_supported,
        (CK_C_EncryptMessage)not_supported,
        (CK_C_EncryptMessageBegin)not_supported,
        (CK_C_EncryptMessageNext)not_supported,
        (CK_C_MessageEncryptFinal)not_supported,
        (CK_C_MessageDecryptInit)not_supported,
        (CK_C_DecryptMessage)not_supported,
        (CK_C_DecryptMessageBegin)not_supported,
        (CK_C_DecryptMessageNext)not_supported,
        (CK_C_MessageDecryptFinal)not_supported,
        (CK_C_MessageSignInit)not_supported,
        (CK_C_SignMessage)not_supported,
        (CK_C_SignMessageBegin)not_supported,
        (CK_C_SignMessageNext)not_supported,
        (CK_C_MessageSignFinal)not_supported,
        (CK_C_MessageVerifyInit)not_supported,
        (CK_C_VerifyMessage)not_supported,
        (CK_C_VerifyMessageBegin)not_supported,
        (CK_C_VerifyMessageNext)not_supported,
        (CK_C_MessageVerifyFinal)not_supported
};

CK_RV C_GetFunctionList(CK_FUNCTION_LIST **ppFunctionList) {
    *ppFunctionList = (CK_FUNCTION_LIST *)&function_list;
    return CKR_OK;
}
