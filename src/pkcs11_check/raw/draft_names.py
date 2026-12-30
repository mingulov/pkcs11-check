"""Mechanism numbers of the draft of PKCS #11 3.3, which is not published yet.

Only for reports. A draft can change, and a module can use one of these numbers for something
else, so a report says "in the draft", and no test selects a mechanism by this list.
"""

#: From the OASIS repository of the standard, state of 29 December 2026.
DRAFT_MECHANISMS = {
    0x1E: "CKM_KMAC128",
    0x22: "CKM_KMAC256",
    0x2F: "CKM_SHAKE_128",
    0x35: "CKM_SHAKE_256",
    0x54: "CKM_IKE2_PRF_MULTI_KEY_DERIVE",
    0x55: "CKM_IKE2_PRF_RESUME_DERIVE",
    0x403B: "CKM_ML_DSA_EXTERNAL_MU_GEN",
    0x403C: "CKM_ML_DSA_EXTERNAL_MU",
    0x403D: "CKM_COMP_SIG_KEY_PAIR_GEN",
    0x403E: "CKM_COMP_SIG",
    0x403F: "CKM_COMP_SIG_EXTERNAL_HASH",
    0x4040: "CKM_COMP_KEM_KEY_PAIR_GEN",
    0x4041: "CKM_COMP_KEM",
    0x4042: "CKM_FRODOKEM_KEY_PAIR_GEN",
    0x4043: "CKM_FRODOKEM",
}
#: The first number that a vendor may use as it likes.
VENDOR_DEFINED = 0x80000000
