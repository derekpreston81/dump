#!/usr/bin/env python3
import os
import re
import subprocess
import sys
 
POLICY_FILE = "/var/saml_protection_v1.txt"
POLICY_NAME = "pol_samlauth_prefixlist_block"
 
POLICY_CONTENT = r'''add responder policy pol_samlauth_prefixlist_block "HTTP.REQ.URL.PATH.SET_TEXT_MODE(IGNORECASE).EQ(\"/cgi/samlauth\") && (HTTP.REQ.BODY(65536).SET_TEXT_MODE(URLENCODED).SET_TEXT_MODE(IGNORECASE).DECODE_USING_TEXT_MODE.AFTER_STR(\"SAMLResponse=\").AFTER_STR(\"SAMLResponse=\").LENGTH.GT(0) || HTTP.REQ.BODY(65536).SET_TEXT_MODE(URLENCODED).SET_TEXT_MODE(IGNORECASE).DECODE_USING_TEXT_MODE.AFTER_STR(\"SAMLResponse=\").BEFORE_STR(\"&\").B64DECODE.REGEX_MATCH(re#(?is)PrefixList.(\"([^\" ]* ){15}|\'([^\' ]* ){15})#))" DROP NOOP''' + "\n"
 
def run_nscli(command):
    cmd = ["nscli", "-U", "%%:nsroot:.", command]
    try:
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout, stderr = proc.communicate()
        out_str = (stdout.decode('utf-8', errors='ignore') if stdout else "") + \
                  (stderr.decode('utf-8', errors='ignore') if stderr else "")
        return out_str.strip()
    except Exception as e:
        print("[!] Error executing command '{}': {}".format(command, e))
        return ""
 
def create_policy_file():
    print("[1] Creating policy file at {}...".format(POLICY_FILE))
    with open(POLICY_FILE, "w") as f:
        f.write(POLICY_CONTENT)
    print("    [✓] Policy file successfully created.")
 
def enable_responder():
    print("[2] Enabling Responder feature on NetScaler...")
    res = run_nscli("enable ns feature responder")
    print("    CLI Output: {}".format(res if res else "Done"))
 
def batch_policy_file():
    print("[3] Batching policy file into NetScaler CLI...")
    res = run_nscli("batch -f {}".format(POLICY_FILE))
    print("    CLI Output: {}".format(res if res else "Done"))
 
def scan_running_config():
    print("[4] Fetching NetScaler running configuration...")
    config = run_nscli("show ns runningConfig")
    
    saml_policies = set()
    auth_vservers = set()
    vpn_vservers = set()
    lb_vservers = set()
    cs_vservers = set()
 
    for line in config.splitlines():
        m_pol = re.search(r"add\s+(?:authentication\s+)?saml(?:Action|Policy)\s+(\S+)", line, re.IGNORECASE)
        if m_pol:
            saml_policies.add(m_pol.group(1))
 
        m_act = re.search(r"add\s+authentication\s+action\s+(\S+)\s+.*-authenticationType\s+SAML", line, re.IGNORECASE)
        if m_act:
            saml_policies.add(m_act.group(1))
 
    for line in config.splitlines():
        # AAA VServers
        m_auth = re.search(r"bind\s+authentication\s+vserver\s+(\S+)\s+-policy\s+(\S+)", line, re.IGNORECASE)
        if m_auth:
            vs_name, pol_name = m_auth.group(1), m_auth.group(2)
            if pol_name in saml_policies or "saml" in pol_name.lower():
                auth_vservers.add(vs_name)
 
        # VPN / Gateway VServers
        m_vpn = re.search(r"bind\s+vpn\s+vserver\s+(\S+)\s+-policy\s+(\S+)", line, re.IGNORECASE)
        if m_vpn:
            vs_name, pol_name = m_vpn.group(1), m_vpn.group(2)
            if pol_name in saml_policies or "saml" in pol_name.lower():
                vpn_vservers.add(vs_name)
 
        # LB VServers pointing to SAML Auth VServers
        m_lb = re.search(r"add\s+lb\s+vserver\s+(\S+).*-Authentication\s+ON.*-authnVsName\s+(\S+)", line, re.IGNORECASE)
        if m_lb:
            lb_vs, authn_vs = m_lb.group(1), m_lb.group(2)
            if authn_vs in auth_vservers:
                lb_vservers.add(lb_vs)
 
        # CS VServers pointing to SAML Auth VServers
        m_cs = re.search(r"add\s+cs\s+vserver\s+(\S+).*-Authentication\s+ON.*-authnVsName\s+(\S+)", line, re.IGNORECASE)
        if m_cs:
            cs_vs, authn_vs = m_cs.group(1), m_cs.group(2)
            if authn_vs in auth_vservers:
                cs_vservers.add(cs_vs)
 
    return auth_vservers, vpn_vservers, lb_vservers, cs_vservers
 
def bind_responder_policy(auth_vservers, vpn_vservers, lb_vservers, cs_vservers):
    print("\n[5] Binding Responder Policy ({}) to detected Virtual Servers:".format(POLICY_NAME))
 
    for vs in auth_vservers:
        cmd = "bind authentication vserver {} -policy {} -type AAA_REQUEST -priority 100".format(vs, POLICY_NAME)
        print("    [+] Binding AAA VServer: {}".format(vs))
        out = run_nscli(cmd)
        if out:
            print("        Output: {}".format(out))
 
    for vs in vpn_vservers:
        cmd = "bind vpn vserver {} -policy {} -type AAA_REQUEST -priority 100".format(vs, POLICY_NAME)
        print("    [+] Binding Gateway VServer: {}".format(vs))
        out = run_nscli(cmd)
        if out:
            print("        Output: {}".format(out))
 
    for vs in lb_vservers:
        cmd = "bind lb vserver {} -policyName {} -priority 100 -gotoPriorityExpression END -type REQUEST".format(vs, POLICY_NAME)
        print("    [+] Binding LB VServer: {}".format(vs))
        out = run_nscli(cmd)
        if out:
            print("        Output: {}".format(out))
 
    for vs in cs_vservers:
        cmd = "bind cs vserver {} -policyName {} -priority 100 -gotoPriorityExpression END -type REQUEST".format(vs, POLICY_NAME)
        print("    [+] Binding CS VServer: {}".format(vs))
        out = run_nscli(cmd)
        if out:
            print("        Output: {}".format(out))
 
def main():
    print("=======================================================")
    print(" SAML Auth NSAAAD Patch by Derek")
    print("=======================================================\n")
 
    create_policy_file()
    enable_responder()
    batch_policy_file()
 
    auth_vs, vpn_vs, lb_vs, cs_vs = scan_running_config()
 
    print("\n--- Detection Results ---")
    print("AAA VServers with SAML:    {}".format(list(auth_vs) if auth_vs else "None found"))
    print("VPN/Gateway VServers:      {}".format(list(vpn_vs) if vpn_vs else "None found"))
    print("LB VServers (SAML Auth):   {}".format(list(lb_vs) if lb_vs else "None found"))
    print("CS VServers (SAML Auth):   {}".format(list(cs_vs) if cs_vs else "None found"))
 
    total_vservers = len(auth_vs) + len(vpn_vs) + len(lb_vs) + len(cs_vs)
    if total_vservers > 0:
        bind_responder_policy(auth_vs, vpn_vs, lb_vs, cs_vs)
    else:
        print("\n[!] No active SAML VServers detected automatically.")
 
    print("\n[✓] Mitigation deployment complete.")
    print("[!] Run 'save ns config' in NS CLI if you wish to persist changes across reboots.")
 
if __name__ == "__main__":
    main()