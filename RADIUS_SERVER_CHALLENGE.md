# RADIUS Server iRule (PAP + Challenge) for F5 BIG-IP

## 1. Purpose

This iRule turns a BIG-IP UDP virtual server into a **RADIUS authentication server**:

- It processes `Access-Request` packets (code 1) using **PAP** (User-Password).
- It supports a **second factor** through `Access-Challenge` (code 11) and `State`.
- It replies with `Access-Accept` (2), `Access-Reject` (3) or `Access-Challenge` (11).
- It returns **F5 Vendor-Specific Attributes** on Access-Accept: role, partition, shell, info, UID and GID.
- RADIUS clients and users are defined in **data groups**.

## 2. Requirements

| Item | Detail |
|---|---|
| Virtual server | UDP, port 1812 (or other), **no pool attached** |
| UDP profile | Standard UDP profile |
| Data group `radius_clients` | Type `ip`, shared secret per client |
| Data group `radius_users` | Type `string`, users |

The data groups must exist **before** the iRule is loaded.

## 3. Installation

### 3.1 RADIUS clients data group

```bash
tmsh create ltm data-group internal radius_clients type ip records add { \
    10.1.1.10/32 { data "KEY mysecret" } \
    10.1.1.20/32 { data "KEY {secret with spaces} REQMSGAUTH_REQUIRE 0 RESPMSGAUTH_INSERT 0" } \
}
```

| Field | Default | Description |
|---|---|---|
| `KEY` | (required) | Shared secret. Wrap in braces if it contains a space or any of `{ } " \ $ [ ]` |
| `REQMSGAUTH_REQUIRE` | **1** | 1: the request Message-Authenticator is mandatory and verified |
| `RESPMSGAUTH_INSERT` | **1** | 1: a Message-Authenticator is added to the response |
| `RFC_2865_COMPLIANCE` | 1 | 1: requires NAS-IP-Address or NAS-Identifier, and User-Password, CHAP-Password or State |

Boolean fields accept `0`, `1`, `true`, `false`, `yes` and `no`.

Defaults apply to fields missing from a client record. For a client that does not send a Message-Authenticator, set `REQMSGAUTH_REQUIRE 0` in its record.

### 3.2 Users data group

```bash
tmsh create ltm data-group internal radius_users type string records add { \
    user1 { data "PASSWORD1 pass1 CHALLENGE 0 INFO f5adminltm ROLE 0 PASSWORD2 pass2 PARTITION all SHELL tmsh UID 0 GID 0" } \
    user2 { data "PASSWORD1 pass1 CHALLENGE 1 PASSWORD2 pass2 INFO f5adminltm ROLE 100" } \
}
tmsh save sys config
```

The key is the user name. The value is a **Tcl list of key/value pairs**.

| Field | Description |
|---|---|
| `PASSWORD1` | First-round password |
| `PASSWORD2` | Second-round password (when `CHALLENGE 1`) |
| `CHALLENGE` | 1: an Access-Challenge is issued after `PASSWORD1` |
| `ROLE` | Integer, sent in F5-LTM-User-Role |
| `PARTITION` | String, sent in F5-LTM-User-Partition |
| `SHELL` | String, sent in F5-LTM-User-Shell |
| `INFO` | String, sent in F5-LTM-User-Info-1 |
| `UID` | Integer, sent in F5-F5OS-UID |
| `GID` | Integer, sent in F5-F5OS-GID |

Rules:

- An **absent or empty** field is not sent.
- A value containing spaces or special characters must be wrapped in braces: `PASSWORD1 {my pass}`.
- `EXISTS` is managed by the iRule and ignored if present in the record.
- A malformed record (odd number of elements) is logged and the user is treated as non-existent.
- Values must be **ASCII**. Integers must be written **without leading zeros**, between 0 and 2,147,483,647.

### 3.3 Deployment

1. Create the iRule `radius` with the provided code.
2. Attach it to the UDP virtual server.
3. Make sure no pool is attached to the virtual server.

## 4. F5 attributes sent

One AVP 26 (Vendor-Specific) **per attribute**, only on Access-Accept.

| Attribute | Record key | Vendor-Id | Type | Format |
|---|---|---|---|---|
| F5-LTM-User-Role | `ROLE` | 3375 | 1 | 32-bit integer |
| F5-LTM-User-Partition | `PARTITION` | 3375 | 2 | string |
| F5-LTM-User-Shell | `SHELL` | 3375 | 4 | string |
| F5-LTM-User-Info-1 | `INFO` | 3375 | 12 | string |
| F5-F5OS-UID | `UID` | 12276 | 1 | 32-bit integer |
| F5-F5OS-GID | `GID` | 12276 | 2 | 32-bit integer |

To change or add an attribute, edit only `static::vsa_defs` in `RULE_INIT`, using the format `{record_key vendor_id type format}`.

AVP layout:

```
26 | length | Vendor-Id (4 bytes) | Vendor-Type (1) | Vendor-Length (1) | value
```

- Integer: total length 12, Vendor-Length 6.
- String: total length 8 + n, Vendor-Length 2 + n, with n ≤ 246.

## 5. How it works

### 5.1 Processing order

1. **Reset** of the `RAVP`, `USER` and `RADCLIENT` arrays (the UDP flow may be reused).
2. **Size check**: payload ≥ 20 bytes and consistent Length field.
3. **Authorized client** check (`radius_clients` data group). Otherwise: silent drop, no log, no table write.
4. **Defaults**, then client configuration lookup. If `KEY` is missing or the value is invalid: log and drop.
5. **Duplicate detection**: the MD5 hash of the payload is looked up in the client's table. A retransmission receives the cached response.
6. **RADIUS validation**:
   - Code ≠ 1: silent drop, no log.
   - Message-Authenticator verified when `REQMSGAUTH_REQUIRE` is 1.
   - RFC 2865 checks and User-Password length check (16 to 128 bytes, multiple of 16).
7. **`UDP::drop`** of the original packet: the iRule replies by itself.
8. **User-Password decryption** (RFC 2865 section 5.2).
9. **Authentication** (section 5.2).
10. **Response encoding**: standard attributes, F5 VSAs (Access-Accept only), Message-Authenticator if enabled, Response-Authenticator.
11. **Delivery** (`UDP::respond`) and response caching.

### 5.2 Authentication flow

```
Request without State
  PASSWORD1 correct?
    ├─ no  → Access-Reject
    └─ yes → CHALLENGE = 1?
              ├─ no  → Access-Accept (+ F5 VSAs)
              └─ yes → Access-Challenge + random State

Request with State
  State found, same client IP and same user, PASSWORD2 correct?
    ├─ yes → Access-Accept (+ F5 VSAs)
    └─ no  → Access-Reject
  (the State is deleted in all cases: single use)
```

- An empty password is never accepted.
- An unknown or expired State falls back to the first-round flow.

### 5.3 Tables used

| Subtable | Key | Value | Idle | Max lifetime |
|---|---|---|---|---|
| `CLIENT_IP` | MD5 hash of the payload | response in hexadecimal | 15 s | 60 s |
| `radius_state` | State (hex) | `CLIENT_IP USER_NAME` | 120 s | 300 s |

In this table, CLIENT_IP and USER_NAME are placeholders for the real client address and user name.

## 6. Procedures

| Proc | Role |
|---|---|
| `get_user_v2 {username}` | Looks the user up in `radius_users`. Returns a key/value list ending with `EXISTS 0` or `EXISTS 1` |
| `add_f5_vsa {avp_var user_data username}` | Appends the F5 AVP 26 attributes to the variable whose **name** is passed (`upvar 1`). Does not modify `RespLength` |

`RespLength` is computed once: `20 + [string length $RespAVP]`, plus 18 when a Message-Authenticator is added.

## 7. Logs

All logs are sent to `local0.` (`/var/log/ltm`). In the messages below, CLIENT_IP, USER_NAME, REASON and KEY_NAME are placeholders.

| Message | Meaning |
|---|---|
| `Invalid data group configuration for CLIENT_IP` | The client value is empty, malformed or has no `KEY` |
| `CLIENT_IP : missing Message-Authenticator attribute` | `REQMSGAUTH_REQUIRE` is 1 and the request has no Message-Authenticator |
| `CLIENT_IP : wrong Message-Authenticator attribute` | Message-Authenticator verification failed |
| `CLIENT_IP : REASON` | Request rejected before authentication (not RFC compliant, missing or invalid password length, missing user name) |
| `Duplicate packet detected ...` | A retransmission was received |
| `Invalid user record in data group for USER_NAME` | The user record is malformed |
| `no ROLE defined for USER_NAME, F5-LTM-User-Role not sent` | Access-Accept sent without a role |
| `invalid integer value for KEY_NAME (USER_NAME), attribute not sent` | A numeric field in the user record is not a valid integer |

Unknown clients and unsupported RADIUS codes produce **no** log.

## 8. Tests

### 8.1 Examples

In the commands below, VIP_ADDRESS is the virtual server address and STATE_VALUE is the State returned by the Access-Challenge.

```bash
# Access-Accept (user without challenge)
echo "User-Name=user1,User-Password=pass1,NAS-IP-Address=10.1.1.10,Message-Authenticator=0x00" \
  | radclient -x VIP_ADDRESS:1812 auth mysecret

# Access-Challenge, then Access-Accept (user with CHALLENGE 1)
echo "User-Name=user2,User-Password=pass1,NAS-IP-Address=10.1.1.10,Message-Authenticator=0x00" \
  | radclient -x VIP_ADDRESS:1812 auth mysecret
echo "User-Name=user2,User-Password=pass2,NAS-IP-Address=10.1.1.10,State=0xSTATE_VALUE,Message-Authenticator=0x00" \
  | radclient -x VIP_ADDRESS:1812 auth mysecret
```

### 8.2 Checklist

| Case | Expected result |
|---|---|
| Valid user without challenge | Access-Accept with F5 VSAs |
| Wrong password | Access-Reject |
| Unknown user | Access-Reject |
| Empty password | Access-Reject |
| Password of 17 to 32 characters | Access-Accept |
| Challenge, then valid second round | Access-Challenge, then Access-Accept |
| Second round with an invented or expired State | Handled as a first round |
| Reused State | Rejected (single use) |
| Retransmission of the same packet | Same response (cache) |
| Request without Message-Authenticator (`REQMSGAUTH_REQUIRE 1`) | Silent drop, `missing` log |
| Unsupported code (for example Accounting) | Silent drop, no log |
| Client not in the data group | Silent drop |
| Several users in a row from the same source port | No attribute inherited from the previous request |

## 9. Security

- **Message-Authenticator required by default**: this limits exposure to Blast-RADIUS (CVE-2024-3596). A client that does not send it must have `REQMSGAUTH_REQUIRE 0` in the data group.
- **Unknown clients and unsupported codes**: dropped with no log and no table write, to limit the effect of spoofed UDP traffic.
- **State**: random single-use value, bound to the client IP and the user name.
- **Passwords**: stored in clear text in `radius_users`, so they are readable by administrators and in UCS archives.
- **Authentication attempts**: no failure counter is implemented, and failures are not logged.
- **Replay**: a captured Access-Request can be replayed once the cache entry has expired (60 s at most).

## 10. Troubleshooting

| Symptom | Likely cause | Action |
|---|---|---|
| No response | Client not in the data group, or unsupported code | Check `radius_clients` and the code sent |
| No response, `missing Message-Authenticator` log | `REQMSGAUTH_REQUIRE` is 1 by default | Make the client send attribute 80, or set `REQMSGAUTH_REQUIRE 0` for this client |
| No response, `wrong Message-Authenticator` log | Shared secret differs between the client and the data group | Check the secret |
| The client rejects the response | Different secret, or a client that does not expect a Message-Authenticator | Check the secret, or set `RESPMSGAUTH_INSERT 0` for this client |
| `Invalid data group configuration` | Secret with special characters but no braces, or empty value | Fix the data group value |
| `TCL error` in `/var/log/ltm` | Invalid boolean or unexpected value in a data group | Read the message and fix the data group |
| User always rejected | User name differs from the data group key, or malformed record | Check the name and the `Invalid user record` log |

## 11. Possible enhancements

- Failure counter per user and per IP (`table incr`) with temporary lockout.
- Store password hashes instead of clear-text passwords.
- New VSAs: add one line to `static::vsa_defs`.
