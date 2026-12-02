# Looks the user up in the "radius_users" data group.
# Returns a Tcl key/value list; EXISTS is appended last so that a record can never override it.
proc get_user_v2 {username} {
    set rec [class match -value -- $username equals $static::user_list]
    if {$rec eq ""} {
        return {EXISTS 0}
    }
    # The record must be a valid Tcl list made of key/value pairs
    if {[catch {llength $rec} n] || ($n % 2) != 0} {
        log local0. "Invalid user record in data group for $username"
        return {EXISTS 0}
    }
    return [concat $rec {EXISTS 1}]
}

# Verifies a password against the hash of the given round.
# hash_list : Tcl list, one entry per round, each entry is SALT:SHA256HEX or SHA256HEX
# round     : index of the round to check (0 = first password)
# Returns 1 if the password matches, 0 otherwise.
# The hash is SHA-256 of SALT followed by the password (the salt may be empty).
proc check_password_hash {hash_list round password} {
    if {$password eq ""} { return 0 }
    if {![string is integer -strict $round] || $round < 0 || $round >= [llength $hash_list]} { return 0 }

    set hash_entry [lindex $hash_list $round]
    set colon [string last ":" $hash_entry]
    if {$colon >= 0} {
        set hash_salt [string range $hash_entry 0 [expr {$colon - 1}]]
        set hash_expected [string range $hash_entry [expr {$colon + 1}] end]
    } else {
        set hash_salt ""
        set hash_expected $hash_entry
    }
    if {$hash_expected eq ""} { return 0 }

    binary scan [sha256 $hash_salt$password] H* hash_computed
    if {$hash_computed eq [string tolower $hash_expected]} { return 1 }
    return 0
}

# Appends the F5 Vendor-Specific Attributes (AVP 26) to the variable named by $avp_var.
# $user_data is the result of [array get USER], $username is only used for logging.
# RespLength is NOT touched: the caller computes it with [string length].
proc add_f5_vsa {avp_var user_data username} {
    upvar 1 $avp_var avp
    array set u $user_data

    if {![info exists u(ROLE)] || $u(ROLE) eq ""} {
        log local0. "no ROLE defined for $username, F5-LTM-User-Role not sent"
    }
    foreach vsa_def $static::vsa_defs {
        set vsa_key    [lindex $vsa_def 0]
        set vsa_vendor [lindex $vsa_def 1]
        set vsa_type   [lindex $vsa_def 2]
        set vsa_format [lindex $vsa_def 3]
        # Attribute absent or empty in the record: not sent
        if {![info exists u($vsa_key)] || $u($vsa_key) eq ""} { continue }
        if {$vsa_format eq "int"} {
            # 32-bit integer, total length 12
            if {![string is integer -strict $u($vsa_key)] || $u($vsa_key) < 0} {
                log local0. "invalid integer value for $vsa_key ($username), attribute not sent"
                continue
            }
            append avp [binary format ccIccI 26 12 $vsa_vendor $vsa_type 6 $u($vsa_key)]
        } else {
            # String, limited to 246 bytes so that the AVP 26 stays under 255 bytes
            set vsa_value [string range $u($vsa_key) 0 245]
            set vsa_len [string length $vsa_value]
            append avp [binary format ccIcca* 26 [expr { $vsa_len + 8 }] $vsa_vendor $vsa_type [expr { $vsa_len + 2 }] $vsa_value]
        }
    }
}

when RULE_INIT {
    set static::client_list "radius_clients"
    # String data group: key = user name, value = Tcl key/value list
    # e.g. user1 := "PASSWORD_HASH {SALT1:HASH1 SALT2:HASH2} INFO f5adminltm ROLE 0 PARTITION all SHELL tmsh UID 0 GID 0"
    # PASSWORD_HASH is a list with one entry per authentication round (SALT:SHA256HEX or SHA256HEX).
    set static::user_list "radius_users"
    # F5 Vendor-Specific Attributes sent on Access-Accept.
    # Each entry: {USER record key, Vendor-Id, Vendor-Type, format (int|str)}
    set static::vsa_defs {
        {ROLE      3375  1 int}
        {PARTITION 3375  2 str}
        {SHELL     3375  4 str}
        {INFO      3375 12 str}
        {UID       12276 1 int}
        {GID       12276 2 int}
    }
}

when CLIENT_DATA {
    # Reset state: the UDP flow may be reused between packets (same source port)
    array unset RAVP
    array unset USER
    array unset RADCLIENT

    # Minimal sanity checks before any RADIUS:: command is used
    if {[UDP::payload length] < 20} { UDP::drop; return }
    binary scan [UDP::payload] @2S HDR_LENGTH
    if {($HDR_LENGTH & 0xFFFF) < 20 || ($HDR_LENGTH & 0xFFFF) > [UDP::payload length]} { UDP::drop; return }

    ############## START OF ALLOWED RADIUS CLIENT IP VALIDATION #################
    # Done first: no log and no table write for unknown clients (protects against spoofed traffic)
    if {![class match -- [IP::client_addr] equals $static::client_list]} {
        # RFC 2865 : A request from a client for which the RADIUS server does not have a shared secret MUST be silently discarded
        UDP::drop
        return
    }
    # Set default values if Datagroup miss this configuration
    set RADCLIENT(REQMSGAUTH_REQUIRE) 1
    set RADCLIENT(RESPMSGAUTH_INSERT) 1
    set RADCLIENT(RFC_2865_COMPLIANCE) 1
    # Retrieve RADIUS client shared secret and radius client capabilities.
    if {[catch {array set RADCLIENT [class match -value -- [IP::client_addr] equals $static::client_list]}] \
        || ![info exists RADCLIENT(KEY)] || $RADCLIENT(KEY) eq ""} {
        log local0. "Invalid data group configuration for [IP::client_addr]"
        UDP::drop
        return
    }
    ############## END OF ALLOWED RADIUS CLIENT IP VALIDATION #################

    binary scan [md5 [UDP::payload]] H* PAYLOAD_HASH
    switch -- [set DUPLICATE_RESPONSE [table lookup -subtable [IP::client_addr] $PAYLOAD_HASH]] {
        "" {
            # Do nothing, not in table
        }
        drop {
            log local0. "Duplicate packet detected with drop decision... dropping again"
            UDP::drop; return
        }
        default {
            log local0. "Duplicate packet detected sending same answer from table"
            # Drop the original packet so that it is not processed further
            UDP::drop
            UDP::respond [binary format H* $DUPLICATE_RESPONSE]
            return
        }
    }

    # RespAVP must exist before it is passed by name to add_f5_vsa
    set RespAVP ""
    set IDENTIFIER [RADIUS::id]

    ############## START OF RFC COMPLIANCE AND SERVER FEATURES VALIDATION #################
    switch -- [RADIUS::code] {
        1 {
            set REQUEST_NOT_ALLOWED 0
            # RFC 2865 : Upon receipt of an Access-Request from a valid client, an appropriate reply MUST be transmitted.
            # EVALUATE REQUEST MESSAGE-AUTHENTICATOR
            # The packet is only modified (replace) when the Message-Authenticator is actually verified.
            set MESSAGE_AUTHENTICATOR [RADIUS::avp 80]
            if {$RADCLIENT(REQMSGAUTH_REQUIRE)} {
                # RFC 2869 : A RADIUS Server receiving an Access-Request with a Message-Authenticator Attribute present MUST calculate the correct value
                # of the Message-Authenticator and silently discard the packet if it does not match the value sent.
                if {$MESSAGE_AUTHENTICATOR eq ""} {
                    log local0. "[IP::client_addr] : missing Message-Authenticator attribute"
                    UDP::drop
                    return
                }
                RADIUS::avp replace 80 [binary format H32 0]
                if {![CRYPTO::verify -alg hmac-md5 -key $RADCLIENT(KEY) -signature $MESSAGE_AUTHENTICATOR [UDP::payload]]} {
                    log local0. "[IP::client_addr] : wrong Message-Authenticator attribute"
                    UDP::drop
                    return
                }
            }
            set USER_NAME [RADIUS::avp 1]
            set USER_PASSWORD [RADIUS::avp 2]
            set CHAP_PASSWORD [RADIUS::avp 3]
            set NAS_IP_ADDRESS [RADIUS::avp 4 ip4]
            set STATE [RADIUS::avp 24]
            set NAS_IDENTIFIER [RADIUS::avp 32]
            if {$RADCLIENT(RFC_2865_COMPLIANCE)} {
                if {$NAS_IP_ADDRESS equals "" && $NAS_IDENTIFIER equals ""} {
                    # RFC 2865 : It MUST contain either a NAS-IP-Address attribute or a NAS-Identifier attribute (or both).
                    set REQUEST_NOT_ALLOWED 1
                    set RAVP(18) "REQUEST NOT RFC COMPLIANT"
                } elseif {$USER_PASSWORD equals "" && $CHAP_PASSWORD equals "" && $STATE equals ""} {
                    # RFC 2865 : An Access-Request MUST contain either a User-Password or a CHAP-Password or a State.
                    set REQUEST_NOT_ALLOWED 1
                    set RAVP(18) "REQUEST NOT RFC COMPLIANT"
                } elseif {$USER_PASSWORD ne "" && $CHAP_PASSWORD ne ""} {
                    # RFC 2865 : An Access-Request MUST NOT contain both a User-Password and a CHAP-Password.
                    set REQUEST_NOT_ALLOWED 1
                    set RAVP(18) "REQUEST NOT RFC COMPLIANT"
                }
            }
            if {$USER_PASSWORD equals ""} {
                set REQUEST_NOT_ALLOWED 1
                set RAVP(18) "USER-PASSWORD NOT SET BUT REQUIRED"
            } elseif {[string length $USER_PASSWORD] < 16 || [string length $USER_PASSWORD] > 128 || ([string length $USER_PASSWORD] % 16) != 0} {
                # RFC 2865 : User-Password is 16 to 128 bytes, a multiple of 16 once padded
                set REQUEST_NOT_ALLOWED 1
                set RAVP(18) "USER-PASSWORD INVALID LENGTH"
            } elseif {$USER_NAME equals ""} {
                set REQUEST_NOT_ALLOWED 1
                set RAVP(18) "USER-NAME NOT SET BUT REQUIRED"
            }
        }
        default {
            # Any other code (responses, Accounting, unknown...) is not supported by this server:
            # silently discard, no reply, no log, no table write.
            UDP::drop
            return
        }
    }
    ############## END OF RFC COMPLIANCE AND SERVER FEATURES VALIDATION #################

    # Extract RADIUS Authenticator from PAYLOAD
    if {![binary scan [UDP::payload] @4a16 Q_AUTHENTICATOR]} {
        log local0. "Drop reason 2 Payload length : [UDP::payload length]"
        table add -subtable [IP::client_addr] -- $PAYLOAD_HASH "drop" 15 60
        UDP::drop
        return
    }
    # DO NOT RELEASE UDP PACKET. Drop it to prevent further process by irule or load balancing to an internal server.
    # When UDP packet dropped, PAYLOAD is dropped and RADIUS Commands not available anymore.
    UDP::drop
    if {$REQUEST_NOT_ALLOWED == 0} {
        ########## START OF PASSWORD DECRYPTION ############################
        binary scan [md5 $RADCLIENT(KEY)$Q_AUTHENTICATOR] WW bx_64bits_1 bx_64bits_2
        binary scan $USER_PASSWORD W* USER_PASSWORD_W_LIST
        set PASSWORD_LIST [list]
        foreach {px_64bits_1 px_64bits_2} $USER_PASSWORD_W_LIST {
            lappend PASSWORD_LIST [expr { $px_64bits_1 ^ $bx_64bits_1 }] [expr { $px_64bits_2 ^ $bx_64bits_2 }]
            binary scan [md5 $RADCLIENT(KEY)[binary format WW $px_64bits_1 $px_64bits_2]] WW bx_64bits_1 bx_64bits_2
        }
        # "a*" keeps trailing spaces (unlike "A*"), only the NUL padding is removed
        binary scan [binary format W* $PASSWORD_LIST] a* PASSWORD
        set PASSWORD [string trimright $PASSWORD [binary format c 0]]
        ########## END OF PASSWORD DECRYPTION ############################

        ########## START OF AUTHENTICATION ############################
        set USER(EXISTS) 0
        array set USER [call get_user_v2 $USER_NAME]

        # List of password hashes: one entry per authentication round
        set HASH_LIST ""
        if {$USER(EXISTS) && [info exists USER(PASSWORD_HASH)]} {
            if {[catch {llength $USER(PASSWORD_HASH)}]} {
                log local0. "Invalid PASSWORD_HASH list in data group for $USER_NAME"
            } else {
                set HASH_LIST $USER(PASSWORD_HASH)
            }
        }
        set HASH_COUNT [llength $HASH_LIST]

        # Determine the current round (0 = first password)
        # The State table value is a Tcl list: CLIENT_IP USER_NAME NEXT_ROUND
        set ROUND 0
        set STATE_OK 1
        if {$STATE ne ""} {
            set state_ctx [table lookup -subtable radius_state -- $STATE]
            # Single use: always deleted
            table delete -subtable radius_state -- $STATE
            if {$state_ctx ne ""} {
                if {[lindex $state_ctx 0] eq [IP::client_addr] && [lindex $state_ctx 1] eq $USER_NAME} {
                    set ROUND [lindex $state_ctx 2]
                } else {
                    # State issued to another client or another user
                    set STATE_OK 0
                }
            }
            # Unknown or expired State: handled as a first round
        }

        # Verify the password against the hash of the current round
        set PASSWORD_OK 0
        if {$STATE_OK} {
            set PASSWORD_OK [call check_password_hash $HASH_LIST $ROUND $PASSWORD]
        }

        if {$PASSWORD_OK} {
            if {($ROUND + 1) < $HASH_COUNT} {
                # More passwords expected: issue another Access-Challenge
                set ResponseCode 11
                set RAVP(18) "Additional Password (round [expr {$ROUND + 2}] of $HASH_COUNT)"
                binary scan [md5 [AES::key 128]] H* state_value
                table add -subtable radius_state -- $state_value [list [IP::client_addr] $USER_NAME [expr {$ROUND + 1}]] 120 300
                set RAVP(24) $state_value
            } else {
                # Last password verified
                set ResponseCode 2
                set RAVP(18) "AUTHENTICATION SUCCEEDED"
            }
        } else {
            set ResponseCode 3
            if {![info exists RAVP(18)]} {set RAVP(18) "wrong username Password"}
        }
        ########## END OF AUTHENTICATION ############################

    } else {
        set ResponseCode 3
        if {[info exists RAVP(18)]} { log local0. "[IP::client_addr] : $RAVP(18)" }
    }

    ########## ENCODING AND DELIVERY OF RADIUS RESPONSE ############################
    foreach attrID [lsort -integer [array names RAVP]] {
        set RAVP($attrID) [string range $RAVP($attrID) 0 252]
        append RespAVP [binary format cca* $attrID [expr {[string length $RAVP($attrID)] + 2}] $RAVP($attrID)]
    }

    # F5 Vendor-Specific attributes: only on Access-Accept, and before the authenticators
    # so that they cover them.
    if {$ResponseCode == 2} {
        call add_f5_vsa RespAVP [array get USER] $USER_NAME
    }

    # Header (20 bytes) + all the attributes added so far
    set RespLength [expr { 20 + [string length $RespAVP] }]

    # CALCULATE RESPONSE MESSAGE-AUTHENTICATOR (default: enabled, can be disabled per client in the data group)
    if {$RADCLIENT(RESPMSGAUTH_INSERT)} {
        set UNSIGNED_RespAVP $RespAVP[binary format ccH32 80 18 [string repeat 0 32]]
        # The Length field must include the Message-Authenticator (18 bytes) before it is signed
        incr RespLength 18
        append RespAVP [binary format cc 80 18][CRYPTO::sign -alg hmac-md5 -key $RADCLIENT(KEY) [binary format ccSa16a* $ResponseCode $IDENTIFIER $RespLength $Q_AUTHENTICATOR $UNSIGNED_RespAVP]]
    }

    # Response Authenticator = MD5(Code+ID+Length+RequestAuth+Attributes+Secret)
    binary scan [md5 [binary format ccSa16a*a* $ResponseCode $IDENTIFIER $RespLength $Q_AUTHENTICATOR $RespAVP $RADCLIENT(KEY)]] H* ResponseAuth
    set RESPONSE [binary format ccSH32a* $ResponseCode $IDENTIFIER $RespLength $ResponseAuth $RespAVP]
    UDP::respond $RESPONSE
    binary scan $RESPONSE H* RESPONSE_HEX
    table add -subtable [IP::client_addr] -- $PAYLOAD_HASH $RESPONSE_HEX 15 60
}
