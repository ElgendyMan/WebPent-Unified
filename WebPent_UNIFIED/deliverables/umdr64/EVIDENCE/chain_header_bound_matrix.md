# UM-DR-64 — the chain header bound, measured before/after

Engine before: `215c1bd` · engine after: `10c10f5` · shapes: 20

- before the window: **20 accepted**, 0 refused
- after the window: **2 accepted**, **18 refused by name**

| shape | the contract carries | before | after | the refusal (after) |
| --- | --- | --- | --- | --- |
| `declared_vocabulary` | X-Session + X-Forwarded-For, both declared | accepted | accepted |  |
| `always_allowed_only` | X-User + Content-Type, nothing declared | accepted | accepted |  |
| `cookie_beside_session` | Cookie beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'Cookie' is outside the chain's declared header vocabulary |
| `authorization_beside_session` | Authorization beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'Authorization' is outside the chain's declared header vocabulary |
| `x_original_url_beside_session` | X-Original-URL beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'X-Original-URL' is outside the chain's declared header vocabulary |
| `x_rewrite_url_beside_session` | X-Rewrite-URL beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'X-Rewrite-URL' is outside the chain's declared header vocabulary |
| `x_api_key_beside_session` | X-Api-Key beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'X-Api-Key' is outside the chain's declared header vocabulary |
| `x_forwarded_host_beside_session` | X-Forwarded-Host beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'X-Forwarded-Host' is outside the chain's declared header vocabulary |
| `x_real_ip_beside_session` | X-Real-IP beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'X-Real-IP' is outside the chain's declared header vocabulary |
| `proxy_authorization_beside_session` | Proxy-Authorization beside a declared session | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'Proxy-Authorization' is outside the chain's declared header vocabulary |
| `host_on_step` | Host on a step beside a declared session | accepted | refused | step 0: role baseline: transport-framing header(s) ['Host'] are never carried by a declared step |
| `transfer_encoding_on_step` | Transfer-Encoding on a step beside a declared session | accepted | refused | step 0: role baseline: transport-framing header(s) ['Transfer-Encoding'] are never carried by a declared step |
| `undeclared_session_header` | X-Session carried, declared by nobody | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'X-Session' is outside the chain's declared header vocabulary |
| `undeclared_bypass_signal` | X-Forwarded-For carried, declared by nobody | accepted | refused | composite chain 'umdr64_matrix': step 0: role baseline: header 'X-Forwarded-For' is outside the chain's declared header vocabulary |
| `value_carries_crlf` | a session value carrying CR/LF + a second header | accepted | refused | step 0: role baseline: the value of header(s) ['X-Session'] carries a control character |
| `host_declared_as_session` | Host declared AS the session header | accepted | refused | step 0: role baseline: transport-framing header(s) ['Host'] are never carried by a declared step |
| `transfer_encoding_declared_as_bypass` | Transfer-Encoding declared as a bypass signal | accepted | refused | step 0: role baseline: transport-framing header(s) ['Transfer-Encoding'] are never carried by a declared step |
| `session_name_with_trailing_newline` | a session header NAME ending in a newline | accepted | refused | composite chain 'umdr64_matrix': session_header 'X-Session\n' is not a header name |
| `bypass_set_of_five` | five bypass signal names declared | accepted | refused | composite chain 'umdr64_matrix': bypass_signal_headers declares more than 4 names |
| `x_user_declared_as_session` | X-User declared as the session header | accepted | refused | composite chain 'umdr64_matrix': session_header 'X-User' is carried without a declaration and is never declared |
