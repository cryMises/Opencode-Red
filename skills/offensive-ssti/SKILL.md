---
name: offensive-ssti
description: "Defensive guidance for preventing, detecting, and remediating server-side template injection (CWE-1336). Covers the root cause of template source built from user input, secure rendering patterns for Jinja2, Twig, Freemarker, Velocity, Pebble, Thymeleaf, Smarty, Mako, ERB, Handlebars, EJS, Pug and Nunjucks, engine hardening and sandboxing, code review with grep and AST checks, log and WAF detection signatures, safe verification with benign canaries, and remediation aligned with OWASP WSTG and MITRE T1190. Use when reviewing template rendering code, hardening a template engine, or triaging suspected template injection."
---

# Server-Side Template Injection — Prevention and Remediation

Server-side template injection (SSTI) occurs when untrusted input becomes part of
a template's *source* instead of a value supplied to a fixed template. The engine
then parses that input as template syntax and may evaluate expressions, invoke
methods, or cross into the host language runtime.

The defensive rule is simple to state and to review: **template source is code
and must be fixed and trusted; user input is data and must only be passed into
the template context.** Every recommendation below follows from that split.

CWE-1336. OWASP WSTG INPVAL-18. MITRE ATT&CK T1190.

## Authorization and Scope

Use this skill only on systems you own or are explicitly authorized in writing to
assess. Before any verification, obtain written authorization that names the
application, environment, and time window; define scope explicitly (hosts,
endpoints, accounts, and production data that must not be touched); follow the
agreed rules of engagement and applicable law; prefer staging or a dedicated test
tenant; use only test accounts you own; and stop and report if testing could
affect availability, other tenants, or data you are not permitted to access.

These procedures support code review, configuration hardening, and confirming
that controls work. They are not a method for gaining access to systems you do
not administer.

## Root Cause and Threat Model

| Usage | Example shape | Risk |
|-------|---------------|------|
| Data passed into a template | `render("hello.html", name=user_name)` | Safe: `name` is a value, not syntax |
| Template source built from input | `render_string("Hello " + user_name)` | Unsafe: input is parsed as template code |

The first form keeps the template grammar fixed at build time. The second moves
the trust boundary: whatever the user sends is compiled and evaluated by the
engine. String formatting, f-strings, concatenation, and "dynamic template"
helpers all produce the unsafe form.

Two distinctions matter during triage:

- **Server-side vs client-side.** AngularJS or Vue may evaluate delimiters in the
  browser. That is client-side template injection, a DOM/XSS problem, not SSTI.
  Confirm where evaluation happens before assigning severity or owner.
- **Expression contexts inside a fixed template.** Thymeleaf preprocessing,
  Spring Expression Language attributes, and filters that accept an expression
  string can reintroduce evaluation. Treat any API that consumes an expression
  string as template source.

Impact depends on the engine and sandbox: a logic-less engine may limit exposure
to data, while an engine with runtime access can reach the host language. Assume
the worst case when scoping a fix; input reaching template source is a
code-injection class bug.

## Secure Rendering Patterns by Engine

The safe shape is consistent: load a template from a fixed, trusted location,
then pass user input as context data. Autoescaping protects HTML output, not the
template grammar, so it is not a substitute for keeping input out of source.

### Jinja2 / Flask (Python)

```python
# VULNERABLE: input concatenated into template source
return render_template_string("Hello " + request.args["name"])
# SAFE: fixed template file, input passed as context
return render_template("hello.html", name=request.args["name"])
```

Flask autoescapes `.html` templates; for a bare `Environment`, use a fixed
`FileSystemLoader` with autoescape and `env.get_template("hello.html")`.

### Twig / Symfony (PHP)

```php
// VULNERABLE: request data used as the template source
$html = $twig->createTemplate('Hello ' . $request->query->get('name'))->render();
// SAFE: fixed template, input passed as context
$html = $twig->render('hello.html.twig', ['name' => $request->query->get('name')]);
```

Twig autoescapes by default; keep `createTemplate()` and template-name construction away from request data.

### Freemarker (Java)

```java
// VULNERABLE: request value becomes the template body
Template t = new Template("hello", new StringReader("Hello " + name), cfg);
// SAFE: fixed template, input exposed through the data model
Template t = cfg.getTemplate("hello.ftl");
Map<String, Object> model = new HashMap<>();
model.put("name", name);
t.process(model, writer);
```

Never pass request data to `new Template(...)`, `Reader` constructors, or `processTemplate` string helpers.

### Velocity (Java)

```java
// VULNERABLE: input evaluated as a Velocity template
engine.evaluate(context, writer, "hello", "Hello " + name);
// SAFE: fixed template resource plus context values
Template t = engine.getTemplate("hello.vm");
context.put("name", name);
t.merge(context, writer);
```

Do not call `evaluate()` on request strings; restrict `$class` and tool access as described below.

### Pebble (Java)

```java
// VULNERABLE: literal template built from request input
PebbleTemplate t = engine.getLiteralTemplate("Hello " + name);
// SAFE: loader-backed fixed template with a context map
PebbleTemplate t = engine.getTemplate("hello.peb");
Map<String, Object> ctx = new HashMap<>();
ctx.put("name", name);
t.evaluate(writer, ctx);
```

Avoid literal-template APIs for input-bearing content; if dynamic templates are required, use a server-side allowlist, not request text.

### Thymeleaf (Java / Spring)

```java
// VULNERABLE: request value used as a view name
return "greeting/" + request.getParameter("view");
// SAFE: fixed view name resolved server-side, data in the model
model.addAttribute("name", request.getParameter("name"));
return "hello";   // templates/hello.html
```

```html
<!-- SAFE: escaped text binding; avoid th:utext with untrusted input -->
<p th:text="${name}">placeholder</p>
```

Do not build view names from request data. Disable SpEL preprocessing
(`__${...}__`) and expression inlining for untrusted values.

### Smarty (PHP)

```php
// VULNERABLE: string template assembled from request data
$smarty->display('string:Hello ' . $_GET['name']);
// SAFE: fixed template file with assigned variables
$smarty->assign('name', $_GET['name']);
$smarty->display('hello.tpl');
```

Do not use `string:` templates with request input; disable `{php}` tags and restrict template directories as shown below.

### Mako (Python)

```python
# VULNERABLE: request input compiled as Mako source
Template("Hello " + name).render()
# SAFE: fixed template file, input as render context
Template(filename="templates/hello.mako").render(name=name)
```

Mako compiles to Python modules and has no built-in sandbox. Treat its source as privileged code:
keep it in version control, load only fixed files, and never compile request text.

### ERB / Rails (Ruby)

```ruby
# VULNERABLE: input interpolated into an ERB source string
ERB.new("Hello #{params[:name]}").result
# SAFE: fixed view with locals (app/views/greetings/hello.html.erb)
render "greetings/hello", locals: { name: params[:name] }
```

Never pass user input to `ERB.new`, `eval`, or `render inline:`; Rails escaping does not make runtime template construction safe.

### Handlebars (Node.js)

```javascript
// VULNERABLE: request value compiled as a Handlebars template
const html = Handlebars.compile("Hello " + req.query.name)({});
// SAFE: fixed template compiled once, input supplied as context
const tpl = Handlebars.compile(fs.readFileSync("views/hello.hbs", "utf8"));
const html = tpl({ name: req.query.name });
```

Register only reviewed helpers, avoid helpers that evaluate strings, and guard
against prototype pollution in context objects built from request data. Use
`Object.create(null)` or key sanitization, and keep `Object.prototype` free of
application-controlled properties.

### EJS (Node.js)

```javascript
// VULNERABLE: request value becomes the EJS template body
const html = ejs.render("Hello " + req.query.name, {});
// SAFE: fixed template file with a data object
const html = await ejs.renderFile("views/hello.ejs", { name: req.query.name });
```

Never let request data set EJS options such as `outputFunctionName` or `compileDebug`; disable `compileDebug` and pin options server-side.

### Pug / Nunjucks (Node.js)

```javascript
// VULNERABLE: input compiled as Pug source
const html = pug.render("p Hello " + req.query.name);
// SAFE: fixed Pug file, input as locals
const html = pug.renderFile("views/hello.pug", { name: req.query.name });
// VULNERABLE: input compiled as a Nunjucks string template
const html = nunjucks.renderString("Hello " + req.query.name, {});
// SAFE: fixed template path, input as context
const html = nunjucks.render("hello.njk", { name: req.query.name });
```

Nunjucks autoescapes by default; keep it on. Both engines allow unbuffered code, so fixed, reviewed templates are the primary control.

## Engine Hardening

Configuration reduces blast radius when a template-source bug slips through. It
does not replace fixing the sink.

| Engine | Hardening control | Notes |
|--------|-------------------|-------|
| Jinja2 | `SandboxedEnvironment`; autoescape | Sandbox limits attribute and call access |
| Twig | `SandboxExtension` with a filter/function/tag allowlist | Sandboxed mode must be enabled explicitly |
| Freemarker | `SAFER_RESOLVER` or `ALLOWS_NOTHING_RESOLVER`; disable `?new` and API builtin | `ALLOWS_NOTHING_RESOLVER` is strictest |
| Velocity | `SecureUberspector`; restrict `ClassTool` and introspection | Prevents arbitrary Java type access |
| Thymeleaf | Disable SpEL preprocessing; avoid expression inlining | Fixed views; prefer `th:text` to `th:utext` |
| Smarty | Disable `{php}` (`PHP_REMOVE`); restrict template dirs | Also disable `string:` templates for request data |
| EJS | `compileDebug: false`; never user-controlled options | Options are code-adjacent; keep them constant |
| Handlebars | No unsafe or string-evaluating helpers; prototype guards | Freeze or isolate context prototypes |
| ERB | Never `eval` user strings; never build ERB source at runtime | Escaping is on by default in Rails views |

```java
// Freemarker: block class instantiation from templates
Configuration cfg = new Configuration(Configuration.VERSION_2_3_32);
cfg.setNewBuiltinClassResolver(TemplateClassResolver.ALLOWS_NOTHING_RESOLVER);
cfg.setAPIBuiltinEnabled(false);
```

```php
// Smarty: remove PHP tags rather than executing them
$smarty->php_handling = Smarty::PHP_REMOVE;
$smarty->setTemplateDir(__DIR__ . '/templates');
$smarty->setCompileDir(__DIR__ . '/var/compile');
```

```python
# Jinja2: sandboxed environment for semi-trusted template authoring
from jinja2.sandbox import SandboxedEnvironment
env = SandboxedEnvironment(autoescape=True)
```

## Code Review Checklist

Review the path from request to engine. The question is always: does untrusted
data reach an API that treats a string as template *source*?

Sinks to find:

- `render_template_string(` and `Environment.from_string(` (Jinja2)
- `Template(` (Jinja2, Mako); `compile(` and `eval(` with request-derived input
- `createTemplate(` (Twig); `getLiteralTemplate(` (Pebble)
- `new Template(` and `processTemplate(` (Freemarker); `evaluate(` (Velocity)
- `renderString(` (Nunjucks); `render(` with a string (EJS, Pug, Handlebars)
- `ERB.new(` and `render inline:` with interpolation (Rails)
- String concatenation into template names or paths (`render(base + user)`)

Read-only discovery commands (run against a local checkout):

```bash
# Python template-source sinks
rg -n "render_template_string|Environment\.from_string|\bTemplate\s*\(" --glob '*.py'
# Twig, Freemarker, Pebble
rg -n "createTemplate|getLiteralTemplate|new Template|processTemplate" --glob '*.{php,java}'
# Node.js string-rendering APIs
rg -n "renderString|Handlebars\.compile|ejs\.render\(|pug\.render\(" --glob '*.{js,ts}'
# Ruby runtime template construction
rg -n "ERB\.new|render\s+inline:" --glob '*.rb'
# Template names or paths assembled from input
rg -n "render\s*\(\s*[^'\"]*\+|getTemplate\s*\(\s*[^'\"]*\+|display\s*\(\s*[^'\"]*\+" --glob '*.{py,php,java,rb,js,ts}'
```

AST-aware queries reduce false positives; match calls whose first argument is
not a string literal:

```text
render_template_string($ARG)  where $ARG is not a literal
Template($ARG)                where $ARG is not a literal
createTemplate($ARG)          where $ARG is not a literal
```

Review safely: work from a read-only checkout or staging; trace each hit to its
request source (a literal-only call is usually safe, a request-derived one is a
finding); verify dynamic-template values come from a server-side allowlist, not
the client; reproduce suspected issues only in an isolated environment with
benign canaries; and record file, line, data flow, and owner with the proposed
fixed template-file pattern rather than an injection string.

## Detection and Monitoring

Layer request-content signals, template error behavior, and host activity.

Request signatures — delimiters that rarely appear in legitimate traffic:

- `{{`, `}}`, `{%`, `%}` — Jinja2, Twig, Handlebars, Nunjucks, Pebble
- `<%`, `%>` — ERB, EJS, Mako
- `#{` — Pebble and some Ruby contexts; `#set(` — Velocity; `<#assign` — Freemarker
- `${...}` combined with class or reflection tokens — Java expression engines

Reflection strings, high-signal when paired with the delimiters above:
`__class__`, `__subclasses__`, `getRuntime`, `ProcessBuilder`, `forName`,
`T(java.lang` (Spring EL type references), and `freemarker.template.utility`.

Example log query (concept; adapt field names to your pipeline):

```text
# Splunk-style search over web access logs
index=web sourcetype=access_combined
| eval haystack=uri."?".form_data
| where match(haystack, "(\{\{|\{%|<%|#\{|#set\(|<#assign)")
| stats count by src_ip, uri, status
```

WAF rule concept: block or challenge requests whose parameters or body contain
template delimiters combined with reflection tokens, while allowlisting known
endpoints that legitimately accept such text (documentation, code editors). Keep
rules narrow to avoid blocking normal content; log matches for tuning. A WAF is
defense in depth, not the control that fixes the sink.

Runtime and host signals:

- Template parse or render errors returned to users, especially ones naming an
  engine (`jinja2.exceptions`, `Twig\Error`, `freemarker.core`, `PebbleException`,
  `Thymeleaf`).
- Unexpected child processes spawned by web workers (`sh`, `bash`, `curl`,
  `nslookup`, `powershell`).
- New files in the web root, upload directories, or `/tmp` created by the
  application user.
- Outbound connections from application hosts to unfamiliar destinations,
  including DNS callbacks and cloud metadata addresses such as `169.254.169.254`.
- Container or serverless functions making network calls they normally do not.

Correlate an HTTP request containing delimiters with a process spawn or outbound
connection in the same request window; that combination is a strong signal.

## Safe Verification

Verify the control without attempting code execution.

1. Deploy the fixed build to staging with a test account you own.
2. Send a literal canary as data, for example `{{7*7}}` as the value of `name`.
3. Confirm the page displays the literal text `{{7*7}}`, **not** `49`. Evaluation
   of arithmetic indicates the input reached template source.
4. Repeat per engine using its delimiters only as literal test data.
5. Confirm autoescaping by sending `<b>canary</b>` as data and verifying it is
   escaped in output.
6. Capture the request, response, and configuration under test for the report.

Prohibited during verification: command-execution chains, object or class
traversal, file reads, reverse or bind shells, outbound data exfiltration, and
any test that could affect other users or production data. If a staging result
suggests real code execution, stop, preserve logs, and escalate through the
agreed incident process.

## Remediation Checklist

- [ ] Inventory every template-rendering call; classify it as fixed-source or
      input-derived.
- [ ] Replace input-derived rendering with a fixed template file plus context
      variables; remove concatenation, f-strings, and interpolation from source.
- [ ] Reject request-controlled template names and paths; resolve views from a
      server-side map or allowlist.
- [ ] Remove literal/string template APIs from request paths for Jinja2, Twig,
      Freemarker, Velocity, Pebble, Thymeleaf, Smarty, Mako, EJS, Pug, Nunjucks,
      and Handlebars.
- [ ] Enable the sandbox and hardening settings above; record the policy in
      configuration management.
- [ ] Turn on autoescaping for HTML output; prefer text bindings over raw HTML.
- [ ] Add CI checks (grep, Semgrep, or AST rules) for the sinks in the review
      section, with a reviewed allowlist for legitimate dynamic templates.
- [ ] Add request-log and WAF detections for delimiters and reflection tokens;
      route matches to the SOC with tuning guidance.
- [ ] Run with least privilege, a read-only root filesystem where possible, and
      egress restrictions to limit impact.
- [ ] Re-run the literal-canary test after each fix and record evidence.

## Reporting Notes

Report findings as code-injection class issues with the data flow from request
parameter to template-source API. Include file and line, engine and version,
whether a sandbox was active, and the fixed pattern applied. Reference CWE-1336
and the applicable OWASP WSTG test. Assign severity from reachability,
authentication requirements, and engine capability, not from a demonstrated
injection. Do not include injection strings in tickets or shared documents; a
literal-canary reproduction is sufficient.

## References

- CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine — https://cwe.mitre.org/data/definitions/1336.html
- OWASP WSTG, Testing for Server-side Template Injection —
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Tests/07-Input_Validation_Testing/18-Testing_for_Server-side_Template_Injection
- PortSwigger Research, Server-Side Template Injection — https://portswigger.net/research/server-side-template-injection
- PortSwigger Web Security Academy, SSTI — https://portswigger.net/web-security/server-side-template-injection
- Jinja2 Sandbox — https://jinja.palletsprojects.com/en/3.1.x/sandbox/
- Twig Sandbox Extension — https://twig.symfony.com/doc/3.x/api.html#sandbox-extension
- Freemarker Security FAQ, TemplateClassResolver —
  https://freemarker.apache.org/docs/app_faq.html#faq_template_uploading_security
  and https://freemarker.apache.org/docs/api/freemarker/core/TemplateClassResolver.html
- Velocity Developer Guide (SecureUberspector) — https://velocity.apache.org/engine/2.3/developer-guide.html
- Thymeleaf Documentation — https://www.thymeleaf.org/documentation.html
- Spring Framework Expression Language — https://docs.spring.io/spring-framework/reference/core/expressions.html
- MITRE ATT&CK T1190, Exploit Public-Facing Application — https://attack.mitre.org/techniques/T1190/
