# Call scenarios

`pkcs11-check scenario` runs a list of PKCS#11 calls from an XML file against a module and compares every answer with the one in the file. The format is the one of the [OASIS PKCS#11 Profiles](https://docs.oasis-open.org/pkcs11/pkcs11-profiles/v3.2/os/pkcs11-profiles-v3.2-os.html), so the test cases of that standard and files that you write yourself run in the same way.

The command is separate from `pkcs11-check test` and from the Provider Behavior Profile: it changes none of their results. A passed scenario says that these calls gave these answers on this token. It is no statement that the module conforms to a profile.

## Run the examples of the standard

```bash
pkcs11-check fetch-data pkcs11-profiles
export P11TEST_PIN=1234
pkcs11-check scenario pkcs11-profiles --module /path/to/module.so --output-file report.json
pkcs11-check scenario --report report.json
```

`fetch-data` downloads the original archive of the standard once, checks its SHA-256 and keeps it unchanged in the data folder, with its notices. The files are not a part of this package, and OASIS sets their terms, which the command prints. After that no network is needed. `fetch-data all` does not include this archive.

Do not expect that these examples pass on a token as it is. Some need an object with a given label. One needs one particular RSA key, of which the standard publishes only the modulus: with a key of your own, the modulus and the signature are different. Others expect details of the token information, such as the version of the interface or the PIN lengths, that only the token of the example has.

## Write your own

```xml
<PKCS11 xmlns="urn:oasis:tc:pkcs11:xmlns">
  <C_Initialize/>
  <C_Initialize rv="OK"/>
  <C_GetSlotList>
    <TokenPresent value="true"/>
    <SlotList length="64"/>
  </C_GetSlotList>
  <C_GetSlotList rv="OK">
    <SlotList><SlotID value="${SlotList.SlotID[0]}"/></SlotList>
  </C_GetSlotList>
  <C_OpenSession>
    <SlotID value="${SlotList.SlotID[0]}"/>
    <Flags value="SERIAL_SESSION RW_SESSION"/>
  </C_OpenSession>
  <C_OpenSession rv="OK">
    <Session value="${Session}"/>
  </C_OpenSession>
  <C_GetSessionInfo>
    <Session value="${Session}"/>
  </C_GetSessionInfo>
  <C_GetSessionInfo rv="OK">
    <SessionInfo>
      <SlotID value="${SlotList.SlotID[0]}"/>
      <State value="RW_PUBLIC_SESSION"/>
      <Flags value="SERIAL_SESSION|RW_SESSION"/>
    </SessionInfo>
  </C_GetSessionInfo>
  <C_CloseSession>
    <Session value="${Session}"/>
  </C_CloseSession>
  <C_CloseSession rv="OK"/>
  <C_Finalize/>
  <C_Finalize rv="OK"/>
</PKCS11>
```

Change `RW_PUBLIC_SESSION` to `RW_USER_FUNCTIONS`, and the report names the step:

```text
FAILED     session.xml  (5 of 6 steps passed)
  step 4, C_GetSessionInfo: the module returned other values than the scenario expects
  step 4 (line 18) C_GetSessionInfo: failed
    SessionInfo.State: expected RW_USER_FUNCTIONS, got RW_PUBLIC_SESSION
```

The rules:

- Every call is a request and the response that follows it. `rv` is the expected return value. An expected error such as `rv="USER_NOT_LOGGED_IN"` is a pass if the module returns it.
- Names are those of the PKCS#11 specification without the prefix of the C type: `hSession` is `Session`, `pTemplate` is `Template`. Constants have no prefix either: `SHA256`, `PRIVATE_KEY`, `OK`. A number works too, for example for a vendor constant.
- Bytes are hexadecimal. Labels are text. Booleans are `true` or `TRUE`, `false` or `FALSE`. Flags are separated by a blank or `|`.
- An output buffer with `length="64"` is passed with that size. Without a length the call asks only for the length, and `${EncryptedData.length}` holds it for the next call. It also holds the length that comes with `BUFFER_TOO_SMALL`. If the module answered this question with another length than the file says, the next call of the same function with the same handles uses the real one. A list such as `MechanismList` always gets enough room, because the number of its entries may vary.
- `${Name}` in a response takes the value that the module returned, and in a later request it stands for it. The same name can be used again: the last call that returned it counts. A search that finds nothing takes the value away from `${Object.Object[0]}` and from every name in its response, so a later call cannot use them with an object of an earlier search. A name that this response does not have, such as the `${Key}` of an earlier search, keeps its value.
- `${...}` in a response that holds a value from another call is a comparison, like `SlotID` in the example, or decrypted `Data` that has to be `${RandomData}`. A handle is always a new value.
- A handle in a request is `0` or a `${...}` that a call returned as a handle, and `OperationState` is a `${...}` that `C_GetOperationState` returned. Another value is refused, because a module could use it as an address.
- The PIN is always `${Pin}`. It is the user PIN of the options, and the SO PIN for `UserType` `SO`, for `C_InitToken`, and for `C_SetPIN` while the security officer is logged in. `UserType` is `USER`, `SO` or `CONTEXT_SPECIFIC` and cannot be a `${...}`, because it decides which PIN is used. A file with a PIN in it is refused.
- The first entry of the slot list is the slot that you select with `--slot` or `--uri`. A call that works with a token in another slot is not made, also if that slot was empty at the start. Questions such as `C_GetSlotInfo` are. The slot is looked up once, before the first scenario.
- Only what a response names is compared. If it names something that the call did not return, that is a difference: for example the entries of a list after a question for its length, or the fields of a structure after an error.
- `<Object length="2"/>` in a response expects two objects without naming their handles.
- An attribute that is a list, such as `ALLOWED_MECHANISMS`, has `<Type value="..."/>` elements, as in `MechanismList`.
- Text between the elements is a comment. The name of the file has no meaning.

The parameter of a mechanism is a hexadecimal `<Parameter value="..."/>` if it is an initialization vector, a counter or another structure without addresses, for example for `AES_CBC`, `AES_CTR` or `AES_KEY_WRAP`. A number such as a MAC length is written as a number. For common mechanisms (PSS, OAEP, GCM, CCM, CTR, ECDH1, HKDF, ChaCha20, EdDSA, ML-DSA, SLH-DSA, PBKDF2 and derivation from data) it can have the fields of its structure:

```xml
<Mechanism>
  <Type value="SHA256_RSA_PKCS_PSS"/>
  <Parameter>
    <HashAlg value="SHA256"/><Mgf value="MGF1_SHA256"/><SLen value="32"/>
  </Parameter>
</Mechanism>
```

Bytes are refused wherever the module could read an address in them, because a file from somebody else could then name any place in the memory of the process. This is so for structures with pointers, such as the one of `AES_GCM`: write the fields. It is also so for every mechanism that this version does not know, vendor mechanisms included, because nobody can tell here what their parameter is; without a parameter they can be used. In the same way an attribute that this version does not know, and every vendor attribute, can be read but not sent with a value. The `Parameter` of a message function can only be empty.

Not supported: `C_GetFunctionList`, `C_GetInterface`, `C_GetInterfaceList`, the asynchronous functions and sessions (`ASYNC_SESSION`), `C_WaitForSlotEvent` without `DONT_BLOCK`, the fields of message parameters, and reading the contents of an attribute that is a template. A file that uses them is refused with the line, before any call.

## Verdicts

| Verdict | Meaning |
|---|---|
| `passed` | Every call was made and answered as expected |
| `failed` | Another return value, another value, an output or a length that no caller could use, or a write to memory next to the output |
| `crashed`, `hung` | The process ended, or gave no answer within `--timeout` seconds, in the named step |
| `incomplete` | Something is missing: the PIN, an object that a search asks for, `--destructive`, a token in the right state; or the scenario needs more than the limits below |
| `skipped` | The module does not have the function, or the token does not list the mechanism. `CKR_FUNCTION_NOT_SUPPORTED` says so, whatever the file expects, unless the function worked before in the same scenario |
| `error` | The file is wrong, or this command cannot run it |

After another return value the rest is not run. After another value the scenario goes on.

A search that finds nothing is `failed` only if it asks for an object that the scenario made and still has, by attributes that the scenario gave it. Otherwise the object is missing on the token, and the scenario is `incomplete`.

A search that finds more objects than the file says shows the number as `may vary`: the token can have others that fit, also from an earlier run. It is `failed` if one of them is surely an object that the scenario destroyed, and with `--exact`. Surely means a session object, because nobody else makes one in this process. For a token object that the module only claims to destroy, use `--exact`.

Section 3.1 of the Profiles lets some items differ, for example the label and the serial number of a token, random and encrypted data, or the number of slots. The report shows them as `may vary`, and they do not fail. `--exact` compares them too, and the number of objects that a search finds, but not handles, slots and the order of lists. Every mechanism that the file names has to be in the list then; otherwise one of them is enough. Blanks at the end of an attribute such as `LABEL` count only with `--exact`. In the information structures they never count, because the standard fills those fields with them. Use `--exact` for known answers in your own files.

If a value differs on an object that was on the token before, the report says so: it may be another object than the one the file was written for.

A write outside the output of a call is found next to the buffers of the call, as in a test run. The other checks of `P11TEST_WATCH_MEMORY`, for reads next to data and for output that is not written, are not made here.

The exit code is 0 if every scenario passed, 1 if one did not (also `incomplete` and `skipped`), 2 for wrong options or if the only problem is a wrong file, and 3 if the module cannot be used.

## What it does to the token

A scenario makes the calls that are in its file, with these limits:

- `C_InitToken`, `C_InitPIN` and `C_SetPIN` need `--destructive`.
- `C_DestroyObject` and `C_SetAttributeValue` need `--destructive` if the object is not one that this scenario created, copied, generated, unwrapped, derived, encapsulated or decapsulated itself. This is so for every object that a search found, and for session objects too. An own object counts only as long as its handle is valid: until it is destroyed, its session or the last session is closed, or, if it may be private, the user logs out. After that the module may give the number to another object. Without the option the step is `incomplete`, the call is not made, and the reason names the option.
- Every call that can put an object on the token needs `--destructive`: `C_CreateObject`, `C_CopyObject`, `C_GenerateKey`, `C_GenerateKeyPair`, and the functions that unwrap, derive, encapsulate or decapsulate a key, with `CKA_TOKEN` true. The new object can take the place of another one: some modules keep one object for each class and `CKA_ID`, and some tokens have a fixed place for each key. A copy without `CKA_TOKEN` counts as a token object if its original can be one. A key can have a template inside, such as `CKA_UNWRAP_TEMPLATE`, that sets `CKA_TOKEN` for the keys made from it. So a call that makes a key from a key that the scenario did not make needs the option too, unless its own template says `CKA_TOKEN` false. If the file alone shows the need, the module is not loaded; otherwise the step is `incomplete` and the call is not made.
- After a login or another call with a PIN that did not succeed, there is no further one for the same user in the run, in this file and in all later ones, also if the file expects the answer, and also after a crash or a hang. Another wrong try could lock the token. Only an answer that surely came before the PIN check, such as `USER_ALREADY_LOGGED_IN`, does not count.
- A scenario can make 100 token objects. The input and the buffers of a call, of all calls together, and the values of all names have limits too.

None of the four examples of the standard needs `--destructive`: they only search and read.

Token objects that a scenario creates and does not destroy are destroyed at the end, also if it stopped early, as long as a session is open and the handle is valid. The report names each one that may be left, by the step that made it and its label: after a crash or a hang, after the scenario closed its sessions, or if the module refused to destroy it.

Each scenario runs in its own process. The first look for the slot is one more process.

## The report file

`--output-file` writes JSON with `kind` `pkcs11-check-scenario-report` and a `version`; other versions are refused. It has the module (file name and SHA-256), the interface and the slot, the options, and for each case the file name, its SHA-256, the archive and the place in it if the file is an unchanged part of the fetched archive, the verdict, the reason and all steps with expected and observed values. The text output is made from this file alone.

PINs are not in the report. Bytes that could be a key, a plaintext or a random number are shown only by their length and the place of the first difference. This stays so if the scenario writes such a value somewhere else, for example into a label: after that all attributes are shown only by their length. If one value contains a PIN of the options, as a text or in hexadecimal, the whole report says `not shown` for every value, and `values_hidden` is true. If only that one were hidden, a file that tries many texts would find the PIN. Return values stay.

This does not protect a secret from the author of a file: a file can compare a key with its own values step by step, and the verdicts tell the result. So run files of strangers only with a test token, and do not send them the report of a token with real keys.
