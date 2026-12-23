from __future__ import annotations

import ctypes

import pytest


def test_get_slot_ids_uses_explicit_token_present_and_confirms_ordered_fills() -> None:
    from pkcs11_check.raw.bootstrap import get_slot_ids
    from pkcs11_check.raw.types_std import CK_SLOT_ID, CK_SLOT_ID_PTR, CK_ULONG_PTR, CKR_OK

    calls: list[int] = []

    class FakeRaw:
        def C_GetSlotList(  # noqa: N802
            self, token_present: int, slot_list: CK_SLOT_ID_PTR | None, count: object
        ) -> int:
            calls.append(token_present)
            count_ptr = ctypes.cast(count, CK_ULONG_PTR)
            if slot_list is None:
                count_ptr[0] = 2
                return CKR_OK

            slots_ptr = ctypes.cast(slot_list, CK_SLOT_ID_PTR)
            slots_ptr[0] = CK_SLOT_ID(7)
            slots_ptr[1] = CK_SLOT_ID(9)
            count_ptr[0] = 2
            return CKR_OK

    assert get_slot_ids(FakeRaw(), token_present=False) == [7, 9]
    assert calls == [0, 0, 0]


def test_open_session_returns_handle_and_passes_explicit_flags() -> None:
    from pkcs11_check.raw.bootstrap import open_session
    from pkcs11_check.raw.types_std import (
        CK_NOTIFY,
        CK_SESSION_HANDLE_PTR,
        CKF_RW_SESSION,
        CKF_SERIAL_SESSION,
        CKR_OK,
    )

    seen: list[tuple[int, int, object, object]] = []

    class FakeRaw:
        def C_OpenSession(  # noqa: N802
            self,
            slot_id: int,
            flags: int,
            application: object,
            notify: object,
            session: object,
        ) -> int:
            seen.append((slot_id, flags, application, notify))
            session_ptr = ctypes.cast(session, CK_SESSION_HANDLE_PTR)
            session_ptr[0] = 41
            return CKR_OK

    handle = open_session(FakeRaw(), slot_id=5, flags=CKF_SERIAL_SESSION | CKF_RW_SESSION)

    assert handle == 41
    assert len(seen) == 1
    assert seen[0][0] == 5
    assert seen[0][1] == CKF_SERIAL_SESSION | CKF_RW_SESSION
    assert seen[0][2] is None
    assert isinstance(seen[0][3], CK_NOTIFY)
    assert not bool(seen[0][3])


def test_login_user_passes_explicit_user_type_and_pin_bytes() -> None:
    from pkcs11_check.raw.bootstrap import login_user
    from pkcs11_check.raw.types_std import CK_UTF8CHAR_PTR, CKR_OK, CKU_CONTEXT_SPECIFIC

    seen: list[tuple[int, int, bytes, int]] = []

    class FakeRaw:
        def C_Login(self, session: int, user_type: int, pin: object, pin_len: int) -> int:  # noqa: N802
            pin_ptr = ctypes.cast(pin, CK_UTF8CHAR_PTR)
            pin_bytes = bytes(pin_ptr[index] for index in range(pin_len))
            seen.append((session, user_type, pin_bytes, pin_len))
            return CKR_OK

    login_user(FakeRaw(), session=99, user_type=CKU_CONTEXT_SPECIFIC, pin=b"1234")

    assert seen == [(99, CKU_CONTEXT_SPECIFIC, b"1234", 4)]


def test_login_user_accepts_bytearray_pin_input() -> None:
    from pkcs11_check.raw.bootstrap import login_user
    from pkcs11_check.raw.types_std import CK_UTF8CHAR_PTR, CKR_OK, CKU_USER

    seen: list[bytes] = []

    class FakeRaw:
        def C_Login(self, session: int, user_type: int, pin: object, pin_len: int) -> int:  # noqa: N802
            pin_ptr = ctypes.cast(pin, CK_UTF8CHAR_PTR)
            seen.append(bytes(pin_ptr[index] for index in range(pin_len)))
            return CKR_OK

    login_user(FakeRaw(), session=17, user_type=CKU_USER, pin=bytearray(b"5678"))

    assert seen == [b"5678"]


def test_login_user_accepts_memoryview_pin_input() -> None:
    from pkcs11_check.raw.bootstrap import login_user
    from pkcs11_check.raw.types_std import CK_UTF8CHAR_PTR, CKR_OK, CKU_USER

    seen: list[bytes] = []

    class FakeRaw:
        def C_Login(self, session: int, user_type: int, pin: object, pin_len: int) -> int:  # noqa: N802
            pin_ptr = ctypes.cast(pin, CK_UTF8CHAR_PTR)
            seen.append(bytes(pin_ptr[index] for index in range(pin_len)))
            return CKR_OK

    login_user(FakeRaw(), session=17, user_type=CKU_USER, pin=memoryview(b"90"))

    assert seen == [b"90"]


def test_login_user_keeps_empty_pin_explicit_instead_of_null() -> None:
    from pkcs11_check.raw.bootstrap import login_user
    from pkcs11_check.raw.types_std import CKR_OK, CKU_USER

    seen: list[tuple[object, int]] = []

    class FakeRaw:
        def C_Login(self, session: int, user_type: int, pin: object, pin_len: int) -> int:  # noqa: N802
            seen.append((pin, pin_len))
            return CKR_OK

    login_user(FakeRaw(), session=17, user_type=CKU_USER, pin=b"")

    assert len(seen) == 1
    assert seen[0][0] is not None
    assert seen[0][1] == 0


def test_login_user_tolerates_user_already_logged_in_for_setup_flows() -> None:
    from pkcs11_check.raw.bootstrap import login_user
    from pkcs11_check.raw.types_std import CKR_USER_ALREADY_LOGGED_IN, CKU_USER

    class FakeRaw:
        def C_Login(self, session: int, user_type: int, pin: object, pin_len: int) -> int:  # noqa: N802
            return CKR_USER_ALREADY_LOGGED_IN

    login_user(FakeRaw(), session=17, user_type=CKU_USER, pin=b"1234")


def test_login_user_rejects_text_pin_input() -> None:
    import pytest

    from pkcs11_check.raw.bootstrap import login_user
    from pkcs11_check.raw.types_std import CKU_USER

    class FakeRaw:
        def C_Login(self, session: int, user_type: int, pin: object, pin_len: int) -> int:  # noqa: N802
            raise AssertionError("should not be called")

    with pytest.raises(TypeError, match="pin must be bytes-like"):
        login_user(FakeRaw(), session=17, user_type=CKU_USER, pin="1234")


def test_login_user_rejects_non_buffer_input() -> None:
    import pytest

    from pkcs11_check.raw.bootstrap import login_user
    from pkcs11_check.raw.types_std import CKU_USER

    class FakeRaw:
        def C_Login(self, session: int, user_type: int, pin: object, pin_len: int) -> int:  # noqa: N802
            raise AssertionError("should not be called")

    with pytest.raises(TypeError, match="pin must be bytes-like"):
        login_user(FakeRaw(), session=17, user_type=CKU_USER, pin=None)


def test_close_session_quietly_is_best_effort_for_teardown() -> None:
    from pkcs11_check.raw.bootstrap import close_session_quietly
    from pkcs11_check.raw.types_std import CKR_SESSION_HANDLE_INVALID

    seen: list[int] = []

    class FakeRaw:
        def C_CloseSession(self, session: int) -> int:  # noqa: N802
            seen.append(session)
            return CKR_SESSION_HANDLE_INVALID

    close_session_quietly(FakeRaw(), 77)

    assert seen == [77]


def test_logout_delegates_to_raw_with_allowed_rvs() -> None:
    from pkcs11_check.raw.bootstrap import logout
    from pkcs11_check.raw.types_std import CKR_OK

    class FakeRaw:
        def C_Logout(self, session: int) -> int:  # noqa: N802
            return CKR_OK

    logout(FakeRaw(), 42)


def test_logout_quietly_catches_exceptions() -> None:
    from pkcs11_check.raw.bootstrap import logout_quietly

    class FakeRaw:
        def C_Logout(self, session: int) -> int:  # noqa: N802
            raise OSError("boom")

    logout_quietly(FakeRaw(), 42)


def test_login_user_with_name_passes_username_to_raw() -> None:
    from pkcs11_check.raw.bootstrap import login_user_with_name
    from pkcs11_check.raw.types_std import CKR_OK

    captured: list[tuple[bytes, int]] = []

    class FakeRaw:
        def C_LoginUser(  # noqa: N802
            self, session: int, user_type: int, pin, pin_len: int, username, username_len: int
        ) -> int:
            captured.append((bytes(username), username_len))
            return CKR_OK

    login_user_with_name(FakeRaw(), 1, 0, b"pin", username=b"alice")
    assert captured == [(b"alice", 5)]


def test_login_user_with_name_raises_when_function_missing() -> None:
    from pkcs11_check.raw.bootstrap import login_user_with_name

    class FakeRaw:
        pass

    try:
        login_user_with_name(FakeRaw(), 1, 0, b"pin")
        assert False, "Should have raised"
    except AttributeError:
        pass


def test_raw_package_exports_bootstrap_helpers() -> None:
    from pkcs11_check.raw import (
        close_session_quietly,
        get_slot_ids,
        login_user,
        login_user_with_name,
        logout,
        logout_quietly,
        open_session,
    )

    assert get_slot_ids is not None
    assert open_session is not None
    assert login_user is not None
    assert close_session_quietly is not None
    assert logout is not None
    assert logout_quietly is not None
    assert login_user_with_name is not None


def _raw_with_label(label_bytes: bytes) -> object:
    """One-slot raw double whose token label is exactly ``label_bytes``."""
    from pkcs11_check.raw.types_std import (
        CK_SLOT_ID,
        CK_SLOT_ID_PTR,
        CK_TOKEN_INFO,
        CK_ULONG_PTR,
        CKR_OK,
    )

    padded = label_bytes.ljust(32, b" ")[:32]

    class FakeRaw:
        def C_GetSlotList(  # noqa: N802
            self, token_present: int, slot_list: CK_SLOT_ID_PTR | None, count: object
        ) -> int:
            count_ptr = ctypes.cast(count, CK_ULONG_PTR)
            if slot_list is None:
                count_ptr[0] = 1
                return CKR_OK
            ctypes.cast(slot_list, CK_SLOT_ID_PTR)[0] = CK_SLOT_ID(7)
            count_ptr[0] = 1
            return CKR_OK

        def C_GetTokenInfo(self, slot_id: int, info_ptr: object) -> int:  # noqa: N802
            info = ctypes.cast(info_ptr, ctypes.POINTER(CK_TOKEN_INFO)).contents
            ctypes.memmove(info.label, padded, 32)
            return CKR_OK

    return FakeRaw()


def test_get_slot_ids_label_filter_matches_valid_label() -> None:
    from pkcs11_check.raw.bootstrap import get_slot_ids

    assert get_slot_ids(_raw_with_label(b"mytoken"), label="mytoken") == [7]
    assert get_slot_ids(_raw_with_label(b"mytoken"), label="other") == []


def test_get_slot_ids_label_filter_survives_malformed_label_bytes() -> None:
    """M-13: non-UTF-8 label bytes degrade the measurement, never raise."""
    from pkcs11_check.raw.bootstrap import get_slot_ids

    # No UnicodeDecodeError; the ASCII tail stays substring-matchable and the
    # offending bytes surface as backslash escapes, as in core/loader.py.
    assert get_slot_ids(_raw_with_label(b"\xff\xfetoken"), label="token") == [7]
    assert get_slot_ids(_raw_with_label(b"\xff\xfetoken"), label="other") == []
    assert get_slot_ids(_raw_with_label(b"\xff\xfetoken"), label="\\xff") == [7]


@pytest.mark.parametrize("handle", [1, 0xFF, 0x1FF, 0xFF00, 0xFFFF, 0xFFFF0001, 0xA5A5A5A5, -5, -1])
def test_every_written_handle_is_accepted(handle: int) -> None:
    """Only zero is no session handle; a sign-extended 32-bit handle is one."""
    from pkcs11_check.raw.bootstrap import confirmed_session_handle
    from pkcs11_check.raw.types_std import CK_SESSION_HANDLE

    value = CK_SESSION_HANDLE(handle).value
    assert confirmed_session_handle(value) == value


@pytest.mark.parametrize("written", [0, 1, 2, 4])
def test_a_short_write_never_confirms_a_handle(written: int) -> None:
    from pkcs11_check.raw.bootstrap import (
        UnconfirmedSessionHandleError,
        confirmed_session_handle,
        session_handle_output,
    )

    output = session_handle_output()
    if written > 1 and ctypes.sizeof(output) == 4:
        pytest.skip("two bytes of a 32-bit handle may equal the pattern by chance")
    ctypes.memset(ctypes.byref(output), 0x11, written)
    with pytest.raises(UnconfirmedSessionHandleError):
        confirmed_session_handle(output.value)
