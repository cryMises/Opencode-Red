---
name: offensive-rce
description: "Review and remediate code-execution paths: inventory interpreters, use argv not shell strings, remove eval, fix templates and deserialization, validate uploads and archives, and add process and network detections."
---

# Code Execution Review and Remediation

## Use when

- Reviewing code where request data reaches a shell, evaluator, template, deserializer, config parser, file parser, or plugin loader.
- Hardening an upload, media, or archive pipeline.
- Triaging a suspected code-execution alert.

## Procedure

1. Inventory interpreters and sinks: OS shell, process argv, `eval`/`Function`, template source, expression language, deserializer, YAML/XML loader, file parser, plugin loader.
2. Trace sources to each sink: query/body parameters, headers, cookies, filenames, uploaded bytes, webhook URLs, queue messages, tenant config.
3. Remove the sink where possible; otherwise constrain the interpreter and prove only trusted values arrive.
4. Add detection for the sink and the process/network behavior it would produce.
5. Verify with rejected-input canaries, not code execution.

## Sink fixes

### OS commands

Prefer a native library. Otherwise pass a fixed executable and an argument vector, never a shell string. Allowlist arguments, reject leading `-`, and never let request data choose the program.

```python
subprocess.run(f"convert {user_path} /srv/out/thumb.png", shell=True)  # VULNERABLE
subprocess.run(["convert", "-resize", "800x600", checked_path, "out.png"],
               shell=False, check=True, timeout=30)                    # FIXED
```

Java: `new ProcessBuilder(List.of("/usr/bin/convert", "-resize", "800x600", src, dst))`.
Node.js: `execFile("/usr/bin/convert", ["-resize", "800x600", f, o], { shell: false }, cb)`.
PHP: prefer Imagick/GD; `escapeshellarg` is locale-dependent, differs on Windows, does not stop leading `-`, and does not protect pipelines.

### Dynamic evaluation

Remove `eval`, `Function`, and runtime `exec` from request paths. Replace calculator-style features with a parser over a small grammar and an operation allowlist.

```python
# FIXED: allowlist arithmetic over a parsed AST
OPS = {ast.Add: operator.add, ast.Sub: operator.sub,
       ast.Mult: operator.mul, ast.Div: operator.truediv}
def evaluate(n):
    if isinstance(n, ast.Constant) and type(n.value) in (int, float):
        return n.value
    if isinstance(n, ast.BinOp) and type(n.op) in OPS:
        return OPS[type(n.op)](evaluate(n.left), evaluate(n.right))
    raise ValueError("not permitted")
```

### Templates

Template source is code. Load templates from a fixed, versioned location; pass request data only as context values.

```python
render_template_string("Hello " + request.args["name"])   # VULNERABLE
render_template("hello.html", name=request.args["name"])  # FIXED
```

Apply to Twig `createTemplate`, Freemarker `new Template`/`processTemplate`, Velocity `evaluate`, Pebble `getLiteralTemplate`, Thymeleaf view names built from parameters, Handlebars `compile`, EJS `render` on a request string, Nunjucks `renderString`. Enable the engine sandbox.

### Deserialization

Native object serialization invokes constructors and magic methods. Use schema-validated JSON instead.

```python
pickle.loads(request.body)                 # VULNERABLE
Order.model_validate_json(request.body)    # FIXED
```

Legacy protocols: Java JEP 290 allowlist (`ObjectInputFilter`), PHP `unserialize(..., ['allowed_classes' => [...]])`, .NET `System.Text.Json`. Python never uses `pickle`, `marshal`, `shelve`, or `dill` on untrusted bytes. Sign payloads crossing a trust boundary and still allowlist classes.

### YAML and XML

```python
yaml.load(stream, Loader=yaml.Loader)   # VULNERABLE
yaml.safe_load(stream)                  # FIXED
```

SnakeYAML: `new Yaml(new SafeConstructor(options))`, reject duplicate keys. XML: disable DTDs and external entities. HOCON: no includes from untrusted paths. Treat tenant-uploaded config as untrusted input.

### Uploads and media

| Control | Implementation |
|---|---|
| Size and name | Size cap; allowlist and lowercase the extension; ignore the client name |
| Content type | Allowlist the declared type; treat it as a hint only |
| Magic bytes | Compare the file signature with the allowed type before storage |
| Re-encoding | Decode and re-encode; strip EXIF and profiles |
| Storage | Random name outside the web root; non-executable; serve as attachment |
| Isolation | Worker with no network, read-only base image, resource limits |
| Lifecycle | Quarantine until validation; delete on failure |

Store under `secrets.token_hex(16) + ".png"`, not the client name. Decode with the image library, reject a mismatched format, re-encode, and save outside the web root.

Keep ImageMagick, ExifTool, and FFmpeg patched; disable unused coders. Process untrusted files in an isolated worker: non-root, no network, read-only filesystem except scratch, seccomp/AppArmor, CPU/memory/time limits. Never mount the container runtime socket.

### Archives

Reject absolute paths, `..`, symlinks, hardlinks, and device nodes. Extract into a fresh directory with restrictive permissions; cap entry count and expanded size. On Python 3.12+, use `tarfile` with `filter="data"`. Extract in the isolated worker.

```python
for m in archive.infolist():
    target = (dest / m.filename).resolve()
    if not target.is_relative_to(dest) or m.issym() or m.islnk():
        raise ValueError(f"rejected archive entry: {m.filename}")
```

### Dependencies

- Maintain a CycloneDX or SPDX SBOM per build.
- Run `pip-audit`, `npm audit`, `osv-scanner`, and OWASP Dependency-Check in CI; fail on known-vulnerable direct dependencies.
- Pin with a lockfile, review transitive updates, set a critical patch SLA.
- Track advisories for Log4j, Spring, Struts, ImageMagick, ExifTool, FFmpeg, SnakeYAML, Jackson; remove unused parsers.

## Known framework cases

| CVE | Component | Fix |
|---|---|---|
| CVE-2021-44228 | Log4j 2 | Upgrade to 2.17.1+; `log4j2.formatMsgNoLookups=true`; remove JNDI lookup; restrict egress |
| CVE-2022-22965 | Spring | Upgrade to 5.3.18+/5.2.20+; disallow `ClassLoader` binding; field allowlists |
| CVE-2017-5638 | Struts 2 | Upgrade; constrain OGNL member access; exclude classes |
| CVE-2022-26134 | Confluence | Upgrade per advisory; restrict outbound traffic |

## Detection

Alert when a web worker spawns a shell or download utility.

```yaml
title: Web Server Worker Spawning Shell or Download Utility
logsource: {category: process_creation, product: linux}
detection:
  parent:
    ParentImage|endswith: ['/nginx', '/apache2', '/httpd', '/php-fpm', '/java', '/node', '/gunicorn']
  child:
    Image|endswith: ['/sh', '/bash', '/dash', '/curl', '/wget', '/nc']
  condition: parent and child
level: high
```

Add IIS (`w3wp.exe` spawning `cmd.exe`/`powershell.exe`), media converters spawning interpreters, outbound connections after a child spawn, encoded or long command lines, and shells running from writable upload directories.

Alert on application egress to new or rare destinations, non-standard ports, DNS labels carrying encoded data, `169.254.169.254` or `metadata.google.internal` from workloads that never use them, unexpected LDAP/RMI, new or modified files in web root/upload/temp, executable permissions under upload paths, scheduler/service/startup/SSH-trust changes, and container writes outside volumes. Default-deny egress with an allowlist.

Alert on template delimiters (`{{`, `{%`, `<%`, `#{`) with reflection identifiers (`__class__`, `getRuntime`, `forName`, `T(java.lang`) and on serialized-object prefixes:

| Format | Hex | Base64 |
|---|---|---|
| Java serialization | `AC ED 00 05` | `rO0AB` |
| .NET BinaryFormatter | `00 01 00 00 00 FF FF FF FF` | `AAEAAAD/////` |
| Python pickle (v4+) | `80 04` / `80 05` | `gASV` |
| PHP serialized | ASCII `O:`, `a:`, `s:` | — |

Tune against real traffic and allowlist legitimate clients. A WAF is compensating, not a fix. Correlate a 2xx upload, a later request to the uploaded path with a script-like extension, and a child process or outbound connection from the web worker in the same window. Two signals are suspicious; three are an incident.

## Incident response

1. Isolate the host; revoke session tokens and cloud credentials; block confirmed destinations; snapshot containers and VMs before power-off.
2. Preserve process trees, command lines, modules, connections, scheduled tasks, image digests, and web/proxy/DNS/auth logs with hashes and UTC timestamps.
3. Trace from the earliest suspicious process or file write back to the request and sink; check for a second vector.
4. Rebuild from a known-good image; patch the component and sink; rotate reachable secrets; redeploy with least privilege and egress restrictions.
5. Review scheduler entries, services, startup scripts, images, CI/CD, IAM roles, and deploy keys for persistence; record root cause, detection gap, and time to detect/contain.

## Verify

1. Deploy the fixed build to staging with a test account you own.
2. Use a canary endpoint that returns `CANARY-OK` plus the literal input; it must not pass input to an interpreter.
3. Send filename metacharacters, template delimiters, and a serialized-object prefix; confirm rejection or literal echo.
4. Upload mismatched extension/content type and confirm rejection; upload a valid file and confirm re-encoding, storage outside the web root, and attachment serving; upload an archive with `..` and confirm refusal and logging.
5. Replay a rejected request and confirm the detection raises a ticket; in a lab you own, start a benign child process from the worker and confirm the parent-child link appears in telemetry.

Do not deploy shells, execute commands through the application, chain to container escape, establish persistence, or exfiltrate data.

## Remediate

- [ ] Inventory interpreters and sinks; document reachability and validation.
- [ ] Replace shell strings with fixed argv; allowlist arguments; block leading `-`.
- [ ] Remove `eval`/`Function`/`exec` from request paths.
- [ ] Keep template source fixed; pass input as context; enable sandboxes.
- [ ] Replace native deserialization with schema-validated JSON; allowlist classes if it remains.
- [ ] Use safe YAML/XML loaders; disable DTDs and external entities.
- [ ] Enforce upload size, extension, content-type, magic-byte, and re-encoding controls; store outside the web root.
- [ ] Isolate file processing with no network, non-root, read-only filesystem, seccomp, and resource limits.
- [ ] Extract archives with canonical path checks, symlink rejection, and size caps.
- [ ] Maintain an SBOM; run dependency scanners in CI; set a patch SLA.
- [ ] Add process, network, file, and request detections; enforce default-deny egress.
- [ ] Add SAST/code-review rules and re-run canary verification after changes.

## References

- CWE-78, CWE-94, CWE-502, CWE-1336; OWASP Top 10 A03/A08; NIST SP 800-53 SI-10; MITRE ATT&CK T1190.
