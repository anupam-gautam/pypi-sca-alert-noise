# Research Questions

## RQ1: How Much of the Alert Volume Is Actually Noise?

**In plain English:** When security scanners inspect a Python project and warn about a vulnerable library, how often does the project actually import that library, and how often does it actually call the specific broken function inside it?

**Paper-ready version:**
> In real-world Python repositories with pinned lock files, what proportion of Critical and High package-level SCA alerts (from OSV-Scanner and Trivy) remain statically reachable at the module-import ($C_{\text{mod}}$) and vulnerable-function ($C_{\text{vuln\_func}}$) levels?

- **What those two levels mean:** Think of a third-party package like a toolbox with one broken tool inside.
  - **Package level** (what normal scanners check): *"The toolbox is sitting in your garage."*
  - **Module-import level ($C_{\text{mod}}$):** *"You actually opened the toolbox in your code (`import ...`)."*
  - **Vulnerable-function level ($C_{\text{vuln\_func}}$):** *"Your code actually picks up and uses the specific broken tool."*
- **How it ties to Phase 1:** This copies the 2-stage filtering method from *SBOM Reality Check* and compares two popular scanners (`OSV-Scanner` and `Trivy`) against the official OSV database (*OSV Ground-Truth Evaluation*) to see if they even agree on the same project.
- **What you produce for the paper:** Total raw alerts, how often `OSV-Scanner` and `Trivy` disagree on identical lock files, and the exact percentage of alerts that disappear at each step (`Package → Import → Function`).

---

## RQ2: Why Do Alerts Turn Out to Be False Alarms?

**In plain English:** When an alert turns out to be harmless, what caused it? Is the library completely unused, is the app only using the safe parts of the library, or is the library buried so deep in the dependency chain that the bad function never gets touched?

**Paper-ready version:**
> What structural factors drive alert attenuation in Python applications—specifically unused ("dead") dependencies versus safe-API usage, broad-API versus narrow-API libraries, and direct (1-hop) versus transitive (multi-hop) dependency chains?

- **What those terms mean:**
  - **Alert attenuation:** How quickly real risk fades away as you move deeper into a project's dependency tree.
  - **Dead dependency vs. safe-API usage:** Either the library is installed in the lock file and never used at all ("dead"), or it is used, just not the vulnerable function ("safe API").
  - **Broad-API vs. narrow-API libraries:** A massive "Swiss Army knife" library with hundreds of functions (broad) versus a tiny library that basically does one thing (narrow). Broad libraries usually create way more false alarms because you rarely use the whole thing.
  - **Direct (1-hop) vs. transitive (2–4 hops):** A library you installed directly (1 hop) versus a library installed by a library installed by another library (multi-hop).
- **How it ties to Phase 1:** This replicates *VulTracer*'s NDSS 2026 method (which studied npm) inside Python, directly matching your Phase 3 hop tracking (1–4 hops) and Phase 4 alert categorization.
- **What you produce for the paper:** A breakdown of why alerts were pruned (dead library vs. safe function), a drop-off curve showing how reachability shrinks from 1 hop to 4 hops, and a comparison of broad vs. narrow Python packages.

---

## RQ3: Where Do Automated Reachability Tools Break Down in Python?

**In plain English:** Even if you use modern code-scanning tools to check whether a vulnerable function is called, what makes them fail or give up in Python—bad vulnerability data, or Python's flexible coding style?

**Paper-ready version:**
> To what extent do missing CVE-to-function advisory metadata and Python-specific language/ecosystem barriers (dynamic dispatch, callbacks, and vendored native C/C++ libraries) limit the accuracy of off-the-shelf static reachability analysis?

- **What those barriers mean:**
  - **Missing CVE-to-function metadata:** Databases like NVD and OSV often tell you which package is vulnerable, but forget to list which exact function name is broken (*VFArchē* found this happens in over 26% of cases). If you don't know the function name, a scanner can't look for it.
  - **Dynamic Python features:** Because Python is flexible, code can call functions indirectly—for example, looking up a function name in a dictionary at runtime (`obj[var]()`) or passing functions around as callbacks. Static scanners (which read code without running it) often lose track of these.
  - **Vendored native C/C++ libraries:** Many Python packages secretly bundle pre-compiled C/C++ code inside their wheels (like OpenSSL inside `cryptography`). A Python-only scanner can't trace a function call once it crosses from Python into C/C++.
- **How it ties to Phase 1:** Reviewers will always ask, *"Isn't static analysis unreliable in Python?"* Turning your Phase 3/4 risk notes—plus your manual spot-check of 50–100 alerts—into RQ3 answers that criticism up front and draws from *VFArchē* and *Cross-Ecosystem Python Analysis*.
- **What you produce for the paper:** How many CVEs were missing function names, your verified accuracy (precision/recall) from manually checking 50–100 alerts, and a categorized list of the exact reasons off-the-shelf tools got stuck.
