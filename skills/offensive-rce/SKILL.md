---
name: offensive-rce
description: "Defensive guidance for preventing, detecting, and remediating remote code execution (CWE-78, CWE-94, CWE-502, CWE-1336). Covers the source-to-sink model for untrusted data reaching OS shells, dynamic evaluators, template engines, expression languages, deserializers, file parsers, and plugin loaders; vulnerable-versus-fixed coding patterns for Python, Java, Node.js, and PHP; YAML, upload, archive, and dependency hardening; Log4Shell, Spring4Shell, and Struts as defensive case studies; process, network, and file telemetry; incident response; and authorized verification with benign canaries. Use when reviewing code for code-execution risk, hardening a parser or upload pipeline, or triaging a suspected RCE alert."
---

# Remote Code Execution — Prevention, Secure Coding, and Detection

Remote code execution is the end state of a data-flow failure: untrusted input
reaches a component that interprets it as code, command syntax, a template, a
serialized object graph, or a parser directive, and that component acts with the
application's privileges. Defensive work is about the path, not a particular string:
find every interpreter, prove which inputs reach it, and make the boundary between
data and code explicit.

CWE-78, CWE-94, CWE-502, CWE-1336. OWASP Top 10 A03 and A08. NIST SP 800-53 SI-10.
MITRE ATT&CK T1190.

## Authorization and Scope

Use this material only on systems you own or are explicitly authorized in writing to
assess. Before any verification:

- Obtain written authorization naming the application, environment, accounts, and
  time window.
- Define scope: hosts, endpoints, processing pipelines, and data not to be touched.
- Follow the agreed rules of engagement and all applicable law and contractual
  obligations.
- Prefer staging or a dedicated test tenant and test accounts you control.
- Stop and report if a test could affect availability, other tenants, or data you are
  not permitted to access.

These procedures support code review, configuration hardening, alert triage, and
confirming that a control behaves as expected. They are not a method for gaining
access to systems you do not administer.

## Threat Model and Root Causes

Every finding has three parts: a **source** (query and body parameters, headers,
cookies, filenames, uploaded bytes, webhook URLs, queue messages, tenant config), a
**sink** (an API giving the data executable meaning), and a **path** (decoding,
concatenation, normalization, defaults, validation). A sink is dangerous only when a
source can reach it, so review is a reachability question and remediation is one of:
remove the sink, constrain the interpreter, or prove only trusted values arrive.

| Interpreter | Example sink | What the data becomes |
|---|---|---|
| OS shell | `subprocess.run(..., shell=True)`, `system` | Command line, including operators and substitution |
| Process argv | `ProcessBuilder`, `execFile`, `Runtime.exec` | Arguments, including option injection |
| Evaluator | `eval`, `Function`, runtime `exec` | Program text |
| Template engine | template *source* compiled from input | Template syntax and expressions |
| Expression language | SpEL, OGNL, MVEL, EL, JEXL | Object navigation and method calls |
| Deserializer | `pickle`, Java serialization, `unserialize`, `BinaryFormatter` | Object graph and magic methods |
| Config parser | YAML, XML, HOCON loaders with object tags | Type construction, entity and URL resolution |
| File parser | image, document, archive, media libraries | Parser directives, embedded scripts, paths |
| Plugin loader | dynamic `require`/`import`/class loading | Module selection and initialization code |

Two root causes recur. **Escaping is not a fix**: encoding helpers remove characters
for one context but not interpretation, a quoted argument beginning with `-` is still
an option, and alternate syntax defeats blocklists; the durable fix is structural.
**Confused trust boundaries**: data validated for one purpose (a display name, a
filename, a locale) is reused later in a different interpreter without
re-validation, so trace every hop.

Convenience APIs deserve suspicion for the same reason: "load from string",
"evaluate", "dynamic template", and "auto-detect type" collapse the data/code
distinction by design. They suit trusted build-time content and are unsafe for
request data.

## Secure Coding by Sink

### OS command execution

Prefer a native library over a subprocess. When a subprocess is unavoidable, pass a
fixed executable and an argument vector, never a shell string; validate each argument
against an allowlist; and never let request data choose the program.

```python
# VULNERABLE: request data concatenated into a shell string
subprocess.run(f"convert {user_path} /srv/out/thumb.png", shell=True)

# SAFE: fixed argv, no shell, allowlisted tool and validated arguments
SAFE_ARG = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")

def run_tool(tool, args):
    if tool not in {"convert", "identify"}:
        raise ValueError("tool not permitted")
    if any(arg.startswith("-") or not SAFE_ARG.match(arg) for arg in args):
        raise ValueError("argument rejected")
    return subprocess.run([tool, *args], shell=False, check=True, timeout=30)
```

The leading-`-` check prevents option injection where the tool has no `--`
terminator. Map user choices such as format to server-side constants. Java uses an
argv list and never a shell:

```java
// SAFE: fixed executable, argv list, no shell interpolation
List<String> cmd = List.of("/usr/bin/convert", "-resize", "800x600", src, dst);
Process p = new ProcessBuilder(cmd).redirectErrorStream(true).start();
```

Node separates the APIs: `exec` runs a string through a shell; `execFile` runs a
program with an argument array and no shell.

```javascript
exec(`convert ${req.query.file} /srv/out/thumb.png`, cb);              // VULNERABLE
execFile("/usr/bin/convert", ["-resize", "800x600", f, o],             // SAFE
         { shell: false, timeout: 30000 }, cb);
```

PHP should use a native extension rather than a shell. `escapeshellarg` is necessary
but not sufficient: it is locale dependent, differs on Windows, does not stop an
argument beginning with `-`, and offers nothing inside a pipeline or remote command.
Escape every argument, pass `--` where supported, and prefer Imagick or GD:

```php
// SAFE: native image API, no shell involved
$image = new Imagick($validatedPath);
$image->resizeImage(800, 600, Imagick::FILTER_LANCZOS, 1);
```

### Dynamic code evaluation

`eval`, `Function`, and runtime `exec` accept program text and cannot be made safe
with untrusted input. Eliminate them, and replace calculator-style features with a
parser over a small grammar or a restricted evaluator with an operation allowlist.

```python
# VULNERABLE: arbitrary Python expression from the request
result = eval(request.args["expr"])

# SAFE: AST walk over arithmetic only; add size and depth limits
OPS = {ast.Add: operator.add, ast.Sub: operator.sub,
       ast.Mult: operator.mul, ast.Div: operator.truediv}

def evaluate(node):
    if isinstance(node, ast.Constant) and type(node.value) in (int, float):
        return node.value
    if isinstance(node, ast.BinOp) and type(node.op) in OPS:
        return OPS[type(node.op)](evaluate(node.left), evaluate(node.right))
    raise ValueError("expression not permitted")
```

For richer expressions use a maintained evaluator with no reflection, type loading, or
method invocation, and keep its function set fixed.

### Template engines

Template *source* is code. Load templates from a fixed, versioned location and pass
request data only as context values. Autoescaping protects HTML output, not the
template grammar.

```python
# VULNERABLE: request value compiled as template source
return render_template_string("Hello " + request.args["name"])

# SAFE: fixed template file, input supplied as context data
return render_template("hello.html", name=request.args["name"])
```

The same rule covers Twig `createTemplate`, Freemarker `new Template` and
`processTemplate`, Velocity `evaluate`, Pebble `getLiteralTemplate`, Thymeleaf view
names built from parameters, Handlebars `compile` on a request string, EJS `render`
on a request string, and Nunjucks `renderString`. Enable each sandbox as defense in
depth, not as the primary fix; see the `offensive-ssti` skill for engine patterns.

### Deserialization

Native object serialization preserves types and invokes constructors and magic methods
during reconstruction: whoever controls the byte stream chooses which classes are
instantiated and which callbacks run. Use a schema instead; JSON decoded into plain
maps or known DTOs removes the gadget surface.

```python
# VULNERABLE: pickle reconstructs arbitrary objects from request bytes
obj = pickle.loads(request.body)

# SAFE: JSON parsed into a typed model with validation
try:
    order = Order.model_validate_json(request.body)   # pydantic model
except ValidationError:
    return bad_request()
```

When a legacy protocol cannot be removed immediately:

- **Java** — enable JEP 290 filters and allowlist application classes; do not rely on
  a blocklist of known gadget packages.
- **PHP** — pass `allowed_classes` to `unserialize`, or pass `false` and decode into
  arrays; prefer `json_decode`.
- **.NET** — `BinaryFormatter` is disabled by default from .NET 5; do not re-enable
  it. Use `System.Text.Json`.
- **Python** — never `pickle`, `marshal`, `shelve`, or `dill` on untrusted bytes.

```java
// SAFE: allow only application DTOs and the base module
ObjectInputFilter f = ObjectInputFilter.Config.createFilter(
        "com.example.dto.*;java.base/*;!*");
ObjectInputStream in = new ObjectInputStream(stream);
in.setObjectInputFilter(f);
```

If serialized data crosses a boundary you do not control, sign it with a keyed MAC
and verify before decoding, and still use a class allowlist: a signature proves
origin, not safety.

### YAML and configuration parsing

Loaders that support arbitrary tags construct objects. Use the safe loader and reject
unexpected tags.

```python
# VULNERABLE: full loader honors application and language-specific tags
data = yaml.load(stream, Loader=yaml.Loader)
# SAFE: safe loader produces only primitive types
data = yaml.safe_load(stream)
```

```java
// SAFE: SnakeYAML SafeConstructor, duplicate keys rejected
LoaderOptions options = new LoaderOptions();
options.setAllowDuplicateKeys(false);
Object data = new Yaml(new SafeConstructor(options)).load(input);
```

Apply the same discipline to XML (disable DTDs and external entities), HOCON (no
includes from untrusted paths), and any "auto-detect and instantiate" config library.
Tenant-uploaded config files are untrusted input.

### File upload and media processing

Storage validation is necessary but not sufficient, because a valid image can still be
a malicious parser input.

| Control | Implementation |
|---|---|
| Size | Enforce at the reverse proxy and application; reject early |
| Extension | Allowlist, lowercase, strip multiple extensions; ignore the client name |
| Content type | Allowlist the declared type, but treat it as a hint only |
| Magic bytes | Compare the file signature with the allowlisted type before storage |
| Re-encoding | Decode and re-encode; strip EXIF and profiles in the same pass |
| Storage | Random server-generated name, outside the web root, non-executable |
| Serving | Dedicated handler or object storage; `Content-Disposition: attachment` |
| Isolation | Worker with no network, read-only base image, resource limits |
| Lifecycle | Quarantine until validation finishes; delete on failure |

```python
# SAFE: verify signature, re-encode, store outside the web root
name = secrets.token_hex(16) + ".png"
with Image.open(upload.stream) as img:
    if img.format != "PNG":
        raise ValueError("unsupported image")
    img.convert("RGB").save(Path("/srv/media") / name)
```

ImageMagick (CVE-2016-3714), ExifTool (CVE-2021-22204), and FFmpeg have all had
code-execution issues reachable through crafted files. Keep them patched, disable
unused coders, and assume a future parser bug. ImageMagick policy removes dangerous
coders and caps resources:

```xml
<policymap>
  <policy domain="coder" rights="none"
          pattern="{MSL,MVG,EPHEMERAL,URL,HTTPS,HTTP,PS,PDF}" />
  <policy domain="resource" name="memory" value="256MiB" />
  <policy domain="resource" name="time" value="30" />
</policymap>
```

Policy is defense in depth. The control that limits a parser bug is process isolation:
a dedicated non-root user, no network, a read-only filesystem except a scratch
directory, seccomp, AppArmor or SELinux, and CPU, memory, and wall-clock limits. Never
mount the container runtime socket into a processing worker.

### Archive extraction

Entries can carry absolute paths, `..` segments, symlinks, hardlinks, and device nodes.
Extraction must resolve each destination and prove it stays inside a fresh directory.

```python
# SAFE: canonical path check, no symlinks, fresh empty destination
def safe_extract(archive, dest):
    dest = dest.resolve()
    for member in archive.infolist():
        target = (dest / member.filename).resolve()
        if not target.is_relative_to(dest):
            raise ValueError(f"path escapes destination: {member.filename}")
        if (member.external_attr >> 16) & 0o170000 == 0o120000:
            raise ValueError("symlink entries are not permitted")
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(member) as src, open(target, "xb") as out:
            shutil.copyfileobj(src, out)
```

Create the destination with restrictive permissions; never extract over an existing
tree; cap entry count and total expanded size to prevent archive bombs; and on Python
3.12+ use `tarfile` with `filter="data"`. Extract in the isolated worker, not the web
process.

### Dependencies and parser supply chain

Most RCE in this class arrives through a library, not first-party code:

- Maintain an SBOM in CycloneDX or SPDX format and regenerate it per build.
- Run `pip-audit`, `npm audit`, `osv-scanner`, or OWASP Dependency-Check in CI and fail
  builds on known-vulnerable direct dependencies.
- Pin versions with a lockfile, review transitive updates, and define a critical patch
  window.
- Subscribe to vendor advisories for shipped parsers (Log4j, Spring, Struts,
  ImageMagick, ExifTool, FFmpeg, SnakeYAML, Jackson).
- Remove unused parsers and format support; every enabled coder is reachable code.
- Require provenance or signature verification for build artifacts and images.

## Case Studies: Expression Evaluation in Frameworks

These incidents share one shape: a framework evaluated attacker-influenced text as a
lookup or expression. The lessons are consistent — disable the evaluation feature,
upgrade, and constrain what evaluation can reach. Payloads are omitted; the CVE
identifiers lead to the vendor advisory and patch level.

| CVE | Component | Root cause | Defensive fix |
|---|---|---|---|
| CVE-2021-44228 | Apache Log4j 2 | Message lookup substitution evaluated logged strings, including JNDI lookups | Upgrade to 2.17.1+; `log4j2.formatMsgNoLookups=true`; remove the JNDI lookup class; restrict egress |
| CVE-2022-22965 | Spring Framework | Data binding reached class-loader properties in specific servlet deployments | Upgrade to 5.3.18+/5.2.20+; disallow binding to `ClassLoader`; field allowlists |
| CVE-2017-5638 | Apache Struts 2 | OGNL evaluated a request header in the multipart parser | Upgrade; constrain OGNL member access and excluded classes; Equifax followed unpatched exposure |
| CVE-2022-26134 | Atlassian Confluence | OGNL injection in a request path | Upgrade per advisory; restrict outbound traffic |
| CVE-2021-3129 | Laravel Ignition | Debug page deserialization and file handling | Disable debug in production; upgrade |
| CVE-2019-0193 | Apache Solr | Velocity template injection via a config API | Upgrade; restrict the config API to trusted administrators |

Log4Shell is the clearest lesson in reach: a logging call is not usually treated as a
security boundary, yet the library performed string substitution with side effects.
Logging and error paths must never evaluate their arguments, and structured logging
avoids the bug class. Egress restrictions turned many attempts into failed DNS or LDAP
connections, which also made detection possible. Spring4Shell and Struts show the same
pattern in data binding and expression languages: reflection-driven frameworks that
accept property names or expressions from requests need explicit allowlists, and the
safe default is to deny binding to infrastructure types.

## Detection and Monitoring

Detection is most reliable when it correlates three layers: the request, the process
tree, and the network. Each layer alone produces noise.

### Process telemetry

The highest-signal indicator is a web worker spawning a shell or a network utility.
Normal request handling does not fork `sh`, `bash`, `cmd.exe`, or `powershell.exe`, and
does not run `curl` or `wget`.

```yaml
title: Web Server Worker Spawning Shell or Download Utility
id: 8f2c1a40-3b7e-4d21-9c55-6a0e2f9b1d34
status: experimental
logsource: {category: process_creation, product: linux}
detection:
  parent:
    ParentImage|endswith: ['/nginx', '/apache2', '/httpd', '/php-fpm',
                           '/java', '/node', '/gunicorn']
  child:
    Image|endswith: ['/sh', '/bash', '/dash', '/curl', '/wget', '/nc']
  condition: parent and child
level: high
```

Adapt paths to your fleet and add a companion rule for IIS (`w3wp.exe` spawning
`cmd.exe` or `powershell.exe`). Endpoint rules should also alert on: Office, PDF, or
media converters spawning interpreters; a worker making an outbound connection
immediately after a child spawn; encoded or unusually long command lines; and shells
whose parent is a container entrypoint but whose working directory is an upload path.

### Network, DNS, and file system

- Egress from application servers to the internet, especially newly registered
  domains, rare destinations, or non-standard ports.
- DNS queries for long random labels or labels containing hostnames, usernames, or
  encoded data — a common sign of command output leaving the network.
- Connections to `169.254.169.254` or `metadata.google.internal` from workloads that
  never use them.
- LDAP, RMI, or other directory protocols from application servers with no business
  reason to speak them.
- New or modified files in the web root, upload directory, or temp directory written
  by the application user; executable permissions under upload or static paths; script
  extensions where only media should exist.
- New entries in scheduler directories, service definitions, startup folders, or SSH
  trust files; container writes outside declared volumes.

Default-deny egress with an allowlist is both a preventive control and a detection
multiplier, because blocked attempts still generate logs.

### Request signatures

At the WAF and in request logs, alert on combinations rather than single tokens.
Template delimiters (`{{`, `{%`, `<%`, `#{`) together with reflection identifiers
(`__class__`, `getRuntime`, `forName`, `T(java.lang`), or `${` followed by a class
reference, are high signal. So are serialized-object signatures:

| Format | Hex prefix | Base64 prefix |
|---|---|---|
| Java serialization | `AC ED 00 05` | `rO0AB` |
| .NET BinaryFormatter | `00 01 00 00 00 FF FF FF FF` | `AAEAAAD/////` |
| Python pickle (v4+) | `80 04` / `80 05` | `gASV` |
| PHP serialized | ASCII `O:`, `a:`, `s:` | — |

```text
index=web sourcetype=access_combined
| eval haystack=lower(uri."?".form_data." ".referer." ".user_agent)
| where match(haystack, "(\{\{|\{%|<%|#\{)")
    AND match(haystack, "(__class__|getruntime|forname|t\(java\.lang|processbuilder)")
| stats count min(_time) as first_seen by src_ip, uri, status
| where count > 2
```

Keep WAF rules narrow and tuned against real traffic. Allowlist documentation sites,
code editors, and API clients that legitimately send such text, and route matches to
review before blocking. A WAF is a compensating control; it does not fix the sink.

### Upload-then-execute correlation

A common pattern is an upload request, then a request to the uploaded path, then a
process spawn or outbound connection. Correlate: (1) a `POST` to an upload or import
endpoint returning 2xx; (2) a subsequent `GET` or `POST` to a path under the upload or
static directory with a script-like extension or unexpected content type; and (3) a
child process or network connection from the web worker in the same request window.
Alert on any two, and treat all three as an incident.

## Incident Response

Assume compromise until evidence says otherwise once code execution is suspected.

**Contain.** Isolate the host or workload from the network while preserving access for
forensics. Revoke session tokens and cloud credentials issued to the workload. Block
confirmed malicious destinations at egress. Snapshot containers and VMs before powering
anything off if memory analysis is in scope.

**Preserve evidence.** Collect process trees, command lines, loaded modules, network
connections, scheduled tasks and services, image digests, and the relevant web, proxy,
DNS, and authentication logs. Export to write-once storage with hashes and record the
timeline in UTC.

**Identify the entry vector.** Trace from the earliest suspicious process or file write
back to the request that caused it, and confirm which sink was reached: command
execution, template evaluation, deserialization, or a parser bug. Check for multiple
vectors, since initial access is often followed by a quieter second one.

**Eradicate and recover.** Rebuild from a known-good image rather than cleaning in
place; code execution frequently leaves modifications that are hard to enumerate. Patch
the component and the sink. Rotate every secret reachable from the host: environment
variables, database credentials, API keys, signing keys, certificates, CI tokens.
Re-deploy with least privilege and egress restrictions.

**Verify persistence is gone.** Review scheduler entries, service definitions, startup
scripts, images and registries, CI/CD pipelines, IAM roles and trust policies, and any
new deploy keys or webhooks. Compare the rebuilt system against the SBOM.

**Post-incident review.** Document root cause, detection gap, time to detect and
contain, and controls added. Update review rules, dependency policy, detections, and
runbooks. Share lessons without exploit detail.

## Safe Verification

Verify that a control works without attempting code execution.

1. Deploy the fixed build to staging with a test account you own.
2. Use a canary endpoint returning a fixed marker, for example
   `GET /internal/canary?input=...` responding with `CANARY-OK` and the literal input
   it received. It must not pass input to any interpreter.
3. Send values that would matter only if input reached a sink — a filename with shell
   metacharacters, a template delimiter sequence, a serialized-object prefix — and
   confirm the application rejects them or stores and returns them literally. Behavior
   must never change based on those characters.
4. Upload a file with mismatched extension and content type and confirm signature checks
   reject it; upload a valid file and confirm it is re-encoded, stored outside the web
   root, and served as an attachment.
5. Upload an archive containing an absolute path and a `..` segment and confirm
   extraction is refused and logged.
6. Replay a rejected request and confirm the WAF or log detection produces a ticket with
   the expected fields.
7. In a lab you own, confirm process telemetry by starting a benign child process from
   the worker and checking that the EDR or log pipeline records the parent-child link.

Prohibited in any environment: deploying web or remote shells, executing commands
through the application, chaining to container escape, establishing persistence,
exfiltrating data, or testing against third parties. If a staging test suggests real
code execution, stop, preserve logs, and escalate through the incident process.

## Remediation Checklist

- [ ] Inventory every interpreter and sink: shells, evaluators, template rendering,
      expression languages, deserializers, config and file parsers, plugin loaders.
- [ ] Trace each sink's sources; document reachability and validation.
- [ ] Replace shell strings with fixed argv execution (`shell=False`, argument arrays,
      `execFile`, `ProcessBuilder`); prefer native libraries.
- [ ] Validate arguments against allowlists; block leading `-`; map user choices to
      server-side constants.
- [ ] Remove `eval`, `Function`, and runtime `exec` from request paths; use a restricted
      parser or safe expression evaluator.
- [ ] Keep template source fixed and trusted; pass input only as context; enable engine
      sandboxes.
- [ ] Replace native object deserialization with schema-validated JSON; where it
      remains, enforce class allowlists and signed payloads.
- [ ] Use safe YAML loaders; disable DTDs, external entities, and object tags.
- [ ] Enforce upload size, extension, content-type, and magic-byte checks; re-encode
      media; store outside the web root; serve as attachment.
- [ ] Process untrusted files in an isolated worker with no network, non-root user,
      read-only filesystem, seccomp/AppArmor, and resource limits.
- [ ] Extract archives with canonical path checks, symlink rejection, size caps, and a
      fresh destination directory.
- [ ] Maintain an SBOM; run `pip-audit`, `npm audit`, `osv-scanner`, and OWASP
      Dependency-Check in CI; define a critical patch SLA.
- [ ] Add process, network, file, and request detections; tune against real traffic.
- [ ] Enforce default-deny egress from application and processing workloads.
- [ ] Add code review or SAST rules for these sinks with a reviewed allowlist for
      exceptions.
- [ ] Re-run the canary verification after each change and record the evidence.

## Reporting Notes

Report findings as code-injection class issues with the full data flow from source to
sink, the file and line, the interpreter and version, and the fix applied. State whether
the sink was reachable pre-authentication and what privileges the process held, since
that determines impact more than any payload. Reference the relevant CWE, OWASP
category, and vendor advisory. Do not include working exploit strings in tickets; a
rejected-input canary and the code diff are sufficient evidence. For incidents, separate
the vulnerability finding from the compromise timeline and containment actions.

## References

- CWE-78 OS Command Injection — https://cwe.mitre.org/data/definitions/78.html
- CWE-94 Code Generation — https://cwe.mitre.org/data/definitions/94.html
- CWE-502 Deserialization of Untrusted Data — https://cwe.mitre.org/data/definitions/502.html
- CWE-1336 Template Engine Neutralization — https://cwe.mitre.org/data/definitions/1336.html
- OWASP Top 10 A03:2021 Injection — https://owasp.org/Top10/A03_2021-Injection/
- OWASP Top 10 A08:2021 Integrity Failures — https://owasp.org/Top10/A08_2021-Software_and_Data_Integrity_Failures/
- OWASP OS Command Injection Defense Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html
- OWASP Deserialization Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html
- OWASP File Upload Cheat Sheet — https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
- NIST SP 800-53 Rev. 5 SI-10 — https://csrc.nist.gov/pubs/sp/800/53/r5/upd1/final
- MITRE ATT&CK T1190 — https://attack.mitre.org/techniques/T1190/
- Apache Log4j Security — https://logging.apache.org/log4j/2.x/security.html
- CISA Log4j Guidance — https://www.cisa.gov/news-events/cybersecurity-advisories/aa21-356a
- Spring CVE-2022-22965 Advisory — https://spring.io/security/cve-2022-22965
- Apache Struts S2-045 (CVE-2017-5638) — https://cwiki.apache.org/confluence/display/WW/S2-045
- Python subprocess security notes — https://docs.python.org/3/library/subprocess.html#security-considerations
- Node.js child_process — https://nodejs.org/api/child_process.html
- Java ObjectInputFilter (JEP 290) — https://openjdk.org/jeps/290
- ImageMagick Security Policy — https://imagemagick.org/script/security-policy.php
