# UM-DR-65 — the plain-spec header bound, measured before/after

Official path before: `203c882` · after: the working tree (over `203c882`) · shapes: 18

- before the window: **16 shapes left the process** with their headers as declared, 0 blocked
- after the window: **3 shapes dispatched** (a real request left the process), **15 blocked by name**

| shape | the spec carries | before | after | the refusal (after) |
| --- | --- | --- | --- | --- |
| `governed_names` | X-User + X-Forwarded-For + Content-Type | dispatched | dispatched |  |
| `declared_session` | X-Session, declared | dispatched | dispatched |  |
| `declared_session_and_bypass` | X-Session + X-Signal, both declared | dispatched | dispatched |  |
| `cookie_beside_user` | Cookie beside X-User | dispatched | blocked | credential_header_not_vault_bound:Cookie |
| `authorization_beside_user` | Authorization beside X-User | dispatched | blocked | credential_header_not_vault_bound:Authorization |
| `x_original_url_beside_user` | X-Original-URL beside X-User | dispatched | blocked | header_outside_declared_vocabulary:X-Original-URL |
| `x_rewrite_url_beside_user` | X-Rewrite-URL beside X-User | dispatched | blocked | header_outside_declared_vocabulary:X-Rewrite-URL |
| `x_api_key_beside_user` | X-Api-Key beside X-User | dispatched | blocked | header_outside_declared_vocabulary:X-Api-Key |
| `x_forwarded_host_beside_user` | X-Forwarded-Host beside X-User | dispatched | blocked | header_outside_declared_vocabulary:X-Forwarded-Host |
| `proxy_authorization_beside_user` | Proxy-Authorization beside X-User | dispatched | blocked | header_outside_declared_vocabulary:Proxy-Authorization |
| `custom_header` | X-Custom-Header beside X-User | dispatched | blocked | header_outside_declared_vocabulary:X-Custom-Header |
| `host_on_step` | Host beside X-User | dispatched | blocked | transport_framing_header_refused:Host |
| `transfer_encoding_on_step` | Transfer-Encoding beside X-User | dispatched | blocked | transport_framing_header_refused:Transfer-Encoding |
| `undeclared_session_header` | X-Session carried, declared by nobody | dispatched | blocked | header_outside_declared_vocabulary:X-Session |
| `value_carries_crlf` | a declared session value carrying CR/LF | dispatched | blocked | header_value_control_character:X-Session |
| `session_name_with_newline` | a session name ending in a newline | dispatched | blocked | header_vocabulary_session_not_a_header_name |
| `bypass_set_of_five` | five bypass signal names declared | dispatched | blocked | header_vocabulary_too_many_bypass_names |
| `host_declared_as_bypass` | Host declared as a bypass signal | dispatched | blocked | header_vocabulary_declares_transport_framing |
