"""pkcs11-check - CLI-first PKCS#11 test suite."""

import os

# Our process must not change what the module under test offers. When first imported,
# ``cryptography`` loads OpenSSL's legacy provider into the default context of the libcrypto
# it links; a module that shares that libcrypto then offers algorithms it does not offer on
# its own. Set here, before anything of ours can import ``cryptography``, and inherited by
# every child process. A value the user has set stays.
os.environ.setdefault("CRYPTOGRAPHY_OPENSSL_NO_LEGACY", "1")

__version__ = "0.4.0"
