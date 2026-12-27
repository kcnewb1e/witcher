# DFIR Challenge - Level 1: Easy
## The Compromised Web Server

**Difficulty:** Easy  
**Platform:** Ubuntu Linux  
**Timezone:** UTC+7  
**Evidence:** Firewall, WAF, EDR logs  
**Date of incident:** 24 December 2026

### Scenario
A public-facing Ubuntu web server is monitored by a firewall, a Web Application Firewall (WAF), and an Endpoint Detection and Response (EDR) agent.

The SOC received suspicious activity from an external source. The WAF recorded an unusual request, and the EDR later observed unexpected process execution on the web server.

You are the DFIR analyst. Determine what happened using only the supplied evidence.

### Challenge questions

1. **Initial Access Identification**  
   Identify the suspected source IP, destination server IP, and targeted service/port from the Firewall and WAF logs.

2. **Attack Technique**  
   What attack behavior is indicated by the suspicious WAF events? Identify the targeted endpoint and supporting WAF evidence.

3. **Execution Evidence**  
   Identify the suspicious process chain in the EDR logs. What process initiated it, which account ran it, and what commands or files indicate execution?

4. **Compromise Assessment**  
   Did the activity progress beyond an attempted attack? Support your conclusion with at least two pieces of evidence from different log sources.

5. **Incident Timeline**  
   Build a chronological timeline with at least five events. Include timestamps, source evidence, and a short explanation of how the events relate.

### Submission format
For each question, provide:
- Answer
- Supporting evidence (filename, timestamp, and relevant log entry)
- Short reasoning

For the timeline, use a table with: `Timestamp | Log Source | Event | Interpretation`.

### Rules
- Do not assume that a WAF alert automatically means successful exploitation.
- Correlate at least two log sources where possible.
- Distinguish suspicious external activity from routine/legitimate activity.
- All logs in this pack are synthetic and created for training.
- No answer key is included in the participant pack.
