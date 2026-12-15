3.10.0 [Dec 15h, 2026]:
---
 * [ADD] Add an optional SQLite storage for the dispatcher configuration, enabled with `--use-db` / `--db-file` in `run` and `config-wizard`. The yaml config is imported on first use and left untouched; without the flag nothing changes. #284
 * [ADD] Start the dispatcher without the config wizard: `run` accepts `--url`, `--agent-token`, `--name`, `--ssl-cert` and `--ssl-ignore` (also as `FARADAY_*` environment variables), creating the config if needed and persisting the values. #285
 * [ADD] Manage executors at runtime from Faraday: create, update, enable/disable and delete them with the `executor_config` event, without restarting the dispatcher. Disabled by default, enable it with `agent.remote_config: true` or `--remote-config` / `FARADAY_REMOTE_CONFIG`. Announce `enabled`, `varenvs_set` and `features` in `join_agent`, and the host's available executors with `agent_capabilities`. Refresh the websocket token on reconnection. Fix the "executor does not exist" run status not reaching Faraday. #286
 * [ADD] Faraday can read the values of an executor's non-sensitive environment variables, the ones its manifest marks as such, with the `read` action of `executor_config`. #291
 * [ADD] Add the `--dispatcher-id` / `FARADAY_DISPATCHER_ID` option, so the registration claims the agent created in Faraday's wizard and keeps its name and description. #292
 * [MOD] Merge `dispatcher_io.py` into `dispatcher.py`, removing the unused legacy dispatcher, so the unit tests now cover the code that actually runs. Restore numeric var env support (e.g. `PORT: 8080`) lost in the socket.io dispatcher. #283
 * [MOD] The agent requires Python 3.11 or later, the versions Faraday supports, and is tested with 3.11, 3.12, 3.13 and 3.14 instead of 3.8, 3.9 and 3.10. The burp executor works again on Python 3.12 and later, where it failed with "No module named 'distutils'" (also in the Docker image, based on Python 3.13). #311
 * [FIX] Pin python-engineio below 4.13 on Python 3.8, where it fails to open the websocket connection with "module aiohttp has no attribute ClientWSTimeout". #286
 * [FIX] Add `--remote-config` to the wizard command and the run options in the docs. #293
 * [FIX] Limit an agent to 10 concurrent runs (`DISPATCHER_MAX_CONCURRENT_RUNS`, extra runs fail with "agent busy"), end executors and report a final status for every run when the agent stops or disconnects, and accept numbers in the list arguments of nmap, naabu and subfinder. #296

3.9.2 [October 6th, 2026]:
---
 * [ADD] Add hardware requirements to the documentation. #275
 * [ADD] Added 176 new executors covering cloud security, code scanning (SAST/SCA), EDR/XDR, attack surface management, threat intelligence, identity, asset inventory, OT, patch management, SIEM, DAST and bug bounty platforms, including Wiz, Prisma Cloud, Checkmarx, Veracode, CrowdStrike, SentinelOne, Splunk, Okta, Censys and HackerOne. #276
 * [ADD] The Docker image now includes Semgrep, Bandit, ShellCheck, Snyk, Gitleaks, TruffleHog, Checkov, tfsec, KICS, Trivy, Grype, Kubescape, kube-bench, Prowler, subfinder, naabu, ffuf, Amass, masscan, dnstwist and theHarvester. #276
 * [ADD] Code scanners (Semgrep, Bandit, Gitleaks, Checkov, etc.) can now clone the Git repository to scan, including private GitHub and GitLab repositories. #276
 * [ADD] Added AI pentesting integrations for Strix, XBOW, Aikido and AWS Security Agent. #276
 * [ADD] Added compliance integrations for Vanta, Drata and Sprinto. Failing controls are imported as vulnerabilities. #276
 * [ADD] Added Vicarius vRx integration to import assets, vulnerabilities, patches, software and incidents. #276
 * [ADD] Added Bagre executors for leaked credential lookup and password spraying. #276
 * [ADD] Added a script to generate Kubernetes deployments for the dispatcher, with a single agent or one agent per executor group. #276
 * [MOD] SonarQube URL can now be set per scan from Faraday. #276
 * [FIX] SonarQube executor no longer writes the API token to the logs or hangs on invalid server responses. #276
 * [FIX] Microsoft Defender executor now imports all machines and vulnerabilities on large tenants. #276
 * [FIX] Cisco Cyber Vision presets options set to false are no longer treated as enabled. #276
 * [FIX] Dependabot executor now keeps the full CVSS v2 vector. #276

3.9.1 [Jan 26th, 2026]:
---
 * [MOD] Extended max_size default value. #251
 * [FIX] Improved error handling to only exit on non-200 HTTP status codes instead of all exceptions. #258
 * [FIX] Changed default GVMD executor socket location. #259
 * [FIX] Fixed pagination for GitHub Secret Detection, Dependabot & CodeQL. #260
 * [MOD] Improved dict key accessing for GH Secrets, CodeQL and Dependabot. #261

3.9.0 [October 8th, 2025]:
---
 * [MOD] Several tools used by Faraday agents have been upgraded to improve performance, compatibility, and security. #190
 * [MOD][BREAKING] Changed parameter type of burp agent, TARGET_URL to list. #229
 * [MOD] Refactor executor parameters to prevent code duplication. #249

3.8.0 [September 1st, 2025]:
---
 * [ADD] Support for --min-severity and --max-severity. #248

3.7.0 [May 19th, 2025]:
---
 * [ADD] Added agent execution status messages, categories for executors and `description` field for agents. #247

3.6.0 [Jan 6th, 2025]:
---
 * [MOD] Introduced an option to retrieve all completed scans from Tenable SC. #242
 * [FIX] Fixed connection issues. #238
 * [FIX] Added more options to the Cisco Cyber Vision executor. #243

3.5.3 [Oct 24th, 2024]:
---
 * [MOD] Changed type of TARGETS and PORT_LIST to list in Nmap agent. #231

3.5.2 [Aug 23rd, 2024]:
---
 * [ADD] Added check after parsing report on Tenable IO. #226

3.5.1 [Jul 11th, 2024]:
---
 * [FIX] Fixed git log. #9999

3.5.0 [Jul 11th, 2024]:
---
 * [ADD] Added agent for Microsoft Defender for Endpoint. #218

3.4.2 [Jun 26th, 2024]:
---
 * [FIX] Implemented scan filtering by 'completed' status in Tenable SC Agent to prevent parsing errors. #223

3.4.1 [May 22nd, 2024]:
---
 * [MOD] Plugins & Agent parameters types requirements updated. #220

3.4.0 [May 22nd, 2024]:
---
 * [ADD] Introducing the new Tenable SC agent, now available for integration. This initial version focuses on supporting scan imports. #216
 * [ADD] Added new agent for Cisco Cyber Vision. Also added severity calc utility. #217
 * [FIX] Fixed agent websocket token not changing on registration token update #200
 * [FIX] Resolved the issue where users were unable to execute user-defined templates and pre-defined TenableIO templates. Additionally, fixed the functionality to retrieve completed scan results and relaunch previously created scans. #214

3.3.0 [Mar 12th, 2024]:
---
 * [ADD] Added hotspots option to SonarQube. #197
 * [ADD] New GitHub CodeQL agent. #208
 * [ADD] Added new agent for GitHub Secrets Scanning. #209
 * [MOD] Now Nessus executor tries to log in again after a 401 response from the Nessus's server. #203
 * [MOD] Change Dependabot agent to work with the new manifest of parameter types. #210
 * [FIX] We were not verifying the configuration value `ignore_ssl` at the moment of `socketio` connection. #212

3.2.0 [Feb 8th, 2024]:
---
 * [ADD] Added dependabot agent. #206

3.0.1 [Dec 22nd, 2023]:
---
 * [FIX] Fixed on_disconnect method and limit python-socketio to 5.8.0 #199

3.0.0 [Dec 13th, 2023]:
---
 * [MOD] Now faraday-dispatcher works with socketio. #195

2.6.3 [Aug 24th, 2023]:
---
 * [FIX] Check the code response for burp executor. #194

2.6.2 [Aug 3rd, 2023]:
---
 * [MOD] Now you can download a existing report in TenableIO. #192

2.6.1 [July 20th, 2023]:
---
 * [FIX] Now nuclei executor use -j flag instead of -json. #187

2.6.0 [July 7th, 2023]:
---
 * [ADD] Added HCL AppScan executor. #186

2.5.1 [Jan 3rd, 2023]:
---
 * [DEL] Now nuclei doesn't check if the target is an ip
 * [MOD] Add a fixes for bandit vuln:
   - Replace assert return code with an if
   - Remove default x_token in nessus executor

2.5.0 [Nov 30th, 2022]:
---
 * [ADD] Add new Sonar Qube executor
 * [ADD] Add tenableio executor
 * [FIX] Make gvm executor compatible with new version of python-gvm
 * [FIX] Now if a venv is int or float it will convert to string

2.4.0 [Oct 26th. 2022]:
---
 * Add Qualys executor
 * [MOD] Change pgrep for psutil in zap executor

2.3.0 [Sep 5th, 2022]:
---
 * Now InsighVM's executer will executa a scan if a site_id is provided
 * Add tags for plugins
 * Add installation in docker file for nmap script: vulners
 * Now the api-key from zap is a enviroment variable
 * [FIX] Change AGENT_CONFIG_HOSTNAME_RESOLUTION por AGENT_CONFIG_RESOLVE_HOSTNAME
 * Update docs

2.2.0 [Jul 25th, 2022]:
---
 * Add timeout parameter to arachni's executor
 * Add python2.7, w3af and its dependencies to docker image
 * Add ignore_info and hostname_resolution options for most executors.
 * Nessus now list in the logs the available templates and uses posixpath.join instead of concat strings.
Nikto now uses only requieres TARGET_URL argument.
 * Fix logs and change .format to fstrings
 * Remove ws from dispatcher.yaml.
 * Now faraday-dispatcher send the parameters of the executors when it
connects to faraday server. Also it checks if there are new enviroment
variables defined in the manifest file and warn the user.

2.1.3 [Dec 13th, 2021]:
---
 * Add --api-token --random-user-agent to wpscan
 * Move shodan executor to official and change logic to work with plugins

2.1.2 [Oct 19th, 2021]:
---
 * ADD script to nmap logic

2.1.1 [Aug 18th, 2021]:
---
 * ADD option via configuration YAML file to ignore ssl errors
 * MOD Wizard connection ports defaults vary if SSL value has changed in the previous configuration
 * [Faraday][faraday] versions: 3.16.0, 3.16.1, 3.16.2, 3.17.0, 3.17.1, 3.17.2

2.1.0 [Aug 9th, 2021]:
---
 * ADD Reminder message to run --token command after wizard
 * FIX `start_date` and `end_date` to be sent as UTC
 * FIX Receiving API error when faraday license is expired
 * ADD Executor for insightvm
 * REMOVE Host and api from burp executor parameters
 * [Faraday][faraday] versions: 3.16.0, 3.16.1, 3.16.2, 3.17.0, 3.17.1, 3.17.2

2.0.0 [Jun 29th, 2021]:
---
 * ADD Executor parameter typing
 * ADD versioning for manifests from typing package
 * FIX typo in wizard
 * [Faraday][faraday] versions: 3.16.0, 3.16.1, 3.16.2, 3.17.0, 3.17.1, 3.17.2

1.5.1 [May 6th, 2021]:
---
 * FIX Burp executor parse the IP
 * [Faraday][faraday] versions: 3.14.3, 3.15.0, 3.15.1

1.5.0 [Mar 30th, 2021]:
---
 * ADD having at least a executor is mandatory, if not it will not save the configuration
 * UPD executor pagination, now each executor have a "unique" id
 * MOD Update all reference to [faraday][faraday] to [API v3][api]
 * MOD Connectivity endpoint is now `/_api/v3/info`
 * MOD Now registration token is needed within the run command. Only needed the first time
 * MOD setting host in the wizard now accepts full urls, such as `https://my.server.com:12345`
 * ADD new plugin to support newer OpenVas/gvm versions (gvm_openvas). The old openvas executor was renamed to
 "openvas_legacy"
 * [Faraday][faraday] versions: 3.14.3, 3.15.0, 3.15.1

1.4.2 [Feb 26th, 2021]:
---
 * MOD Update faraday-plugins version, improving nessus plugin process
 * [Faraday][faraday] versions: 3.14.0, 3.14.1, 3.14.2

1.4.1 [Feb 17th, 2021]:
---
 * MOD Various UX improves in wizard:
    * ADD special character control in name executor
    * ADD More verbose info
    * It is possible to exit wizard if its misconfigurated (will not be saved)
    * FIX Not choosing executor (Using Q) generates correct config file
    * MOD max data sent to server option is a manual edit configuration
    * MOD more extensive default list of official executors
    * MOD change color for options "next page" "don't choose"
 * ADD new WPScan executor that does not need docker anymore
 * FIX in nuclei_exclude parameter for nuclei executor
 * [Faraday][faraday] versions: 3.14.0, 3.14.1, 3.14.2

1.4.0 [Dec 23rd, 2020]:
---
 * A base_route can be added before the root of the server (e.g:
https://my.company.com/faraday/ as / of faraday)
 * Add duration to bulk_create to be set correctly
 * The new official executors are:
    * [nuclei](https://github.com/projectdiscovery/nuclei)
    * reports: local report consumed by faraday-plugins
 * Add new flags for nmap executor: `-sC`,`-sV`,`-Pn`,`--script-timeout`,`--host-timeout`,`--top-ports`
 * Fix bug nmap and nessus executors to execute with the dispatcher environment
 * Fix nmap executor when http(s) scheme passed as target
 * [Faraday][faraday] versions: 3.14.0, 3.14.1, 3.14.2

1.3.1 [Sep 7th, 2020]:
---
 * Add proxy setup by HTTP_PROXY or HTTPS_PROXY environment variables
 * Fix default report name with the nessus executor
 * [Faraday][faraday] versions: 3.12.0

1.3.0 [Sep 3rd, 2020]:
---
 * An Agent can post data to multiples workspaces
 * The `run` command tries to migrate the configuration to the latest version from
 others as the `config-wizard` does
 * Improve agent signal management and server disconnection, affecting the exit code
 * The wizard page size can be customized (See:
`faraday-dispatcher config-wizard --help` )
 * The new official executors are:
    * burp
    * crackmapexec
 * Arachni executor generates reports in /tmp now
 * Nmap executor updates use of nmap plugin (byte-string to string response)
 * [Faraday][faraday] versions: 3.12.0

1.2.1 [Jun 22nd, 2020]:
---
 * Now the dispatcher runs the check commands before running an executor
 * Fix error when connects with faraday fails when trying to access with SSL to not SSL server
 * Fix error when connects with faraday fails when server does not respond
 * Fix error when connects with faraday fails when SSL verification fails
 * Fix error attempting to create an executor with a comma in the name
 * Now the wizard ask if you want use the default SSL behavior
 * Started the process of [documentation][doc]
 * The new official executors are:  
    * arachni
    * openvas
    * zap
 * Nmap executor now acepted multi target
 * Fix W3af executor now uses python2
 * Escape user-controlled executor parameters in order to prevent OS argument injection (not command injection)
 * [Faraday][faraday] versions: 3.11, 3.11.1, 3.11.2

1.2 [May 27th, 2020]:
---
 * Now we have official executors, packaged with the dispatcher
 * Fix error when killed by signal
 * Fix error when server close connection
 * Fix error when ssl certificate does not exists
 * Fix error when folder `~/.faraday` does not exists, creating it
 * The new official executors are:  
    * nessus
    * nikto
    * nmap
    * sublist3r
    * wpscan
    * w3af
 * [Faraday][faraday] versions: 3.11, 3.11.1, 3.11.2

1.1 [Apr 22th, 2020]:
---
 * The dispatcher now runs with a `faraday-dispatcher run` command
 * `faraday-dispatcher wizard` command added which generates configuration .ini file
 * Manage execution_id within WS and API communication
 * The route of [Faraday][faraday] ws comunication change from / to /websockets
 * Better error management, now shows error and exceptions depending on log levels
 * Better management of invalid token errors
 * Add ssl support
 * [Faraday][faraday] versions: 3.11, 3.11.1, 3.11.2

1.0 [Dec 17th, 2019]:
---
 * You can add fixed parameters than shouldn't came by the web (e.g. passwords) are set in the dispatcher.ini
 * Now its possible to manage multiple executors within one agent
 * Now is possible to receive params from the [Faraday][faraday] server
 * [Faraday][faraday] versions: 3.10, 3.10.1, 3.10.2

0.1 [Oct 31th, 2019]:
---
 * First beta version published
 * Basic structure implemented, with executor with fixed values
 * [Faraday][faraday] versions: 3.9.2, 3.9.3

[faraday]: https://github.com/infobyte/faraday
[doc]: https://docs.agents.faradaysec.com
[api]: https://api.faradaysec.com
