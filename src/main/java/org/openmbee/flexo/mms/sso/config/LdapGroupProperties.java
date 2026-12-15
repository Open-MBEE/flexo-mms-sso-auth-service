package org.openmbee.flexo.mms.sso.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * LDAP group lookup used when {@code flexo.sso-auth-service.group_source} is "ldap": a user's groups are
 * their LDAP memberships among the groups that already exist in layer1.
 */
@ConfigurationProperties(prefix = "flexo.sso-auth-service.ldap")
public class LdapGroupProperties {

    /** e.g. ldaps://ldap.example.org:636 */
    private String url = "";
    private String base = "";
    /** Relative user DN; %s is the escaped user id and ",{base}" is appended. */
    private String userDnPattern = "uid=%s,ou=users";
    /** Service account used to search (simple bind); leave blank to bind anonymously. */
    private String bindDn = "";
    private String bindPassword = "";
    /** First %s is the user DN, second the "attr=name)(attr=name" alternatives of the layer1 groups. */
    private String groupSearchFilter = "(&(objectclass=group)(uniqueMember=%s)(|(%s)))";
    private String groupAttribute = "cn";
    /** Prefix of layer1 group ids that map to LDAP groups; also the prefix of the JWT group names. */
    private String groupNamespace = "ldap/group/";
    /** Network URL of layer1, read with a short-lived service token to list existing groups. */
    private String layer1Url = "";
    private String serviceUsername = "sso-provisioner";
    /** Must match the mms:id of the bootstrap SuperAdmins group in cluster.trig. */
    private String superAdminsGroupId = "super_admins";
    private long layer1GroupsCacheTtl = 60000;
    private long timeout = 5000;
    /** Accept any ldaps:// certificate and hostname. Insecure: for troubleshooting only. */
    private boolean insecureSkipTlsVerify = false;

    public String getUrl() { return url; }
    public void setUrl(String url) { this.url = url; }
    public String getBase() { return base; }
    public void setBase(String base) { this.base = base; }
    public String getUserDnPattern() { return userDnPattern; }
    public void setUserDnPattern(String userDnPattern) { this.userDnPattern = userDnPattern; }
    public String getBindDn() { return bindDn; }
    public void setBindDn(String bindDn) { this.bindDn = bindDn; }
    public String getBindPassword() { return bindPassword; }
    public void setBindPassword(String bindPassword) { this.bindPassword = bindPassword; }
    public String getGroupSearchFilter() { return groupSearchFilter; }
    public void setGroupSearchFilter(String groupSearchFilter) { this.groupSearchFilter = groupSearchFilter; }
    public String getGroupAttribute() { return groupAttribute; }
    public void setGroupAttribute(String groupAttribute) { this.groupAttribute = groupAttribute; }
    public String getGroupNamespace() { return groupNamespace; }
    public void setGroupNamespace(String groupNamespace) { this.groupNamespace = groupNamespace; }
    public String getLayer1Url() { return layer1Url; }
    public void setLayer1Url(String layer1Url) { this.layer1Url = layer1Url; }
    public String getServiceUsername() { return serviceUsername; }
    public void setServiceUsername(String serviceUsername) { this.serviceUsername = serviceUsername; }
    public String getSuperAdminsGroupId() { return superAdminsGroupId; }
    public void setSuperAdminsGroupId(String superAdminsGroupId) { this.superAdminsGroupId = superAdminsGroupId; }
    public long getLayer1GroupsCacheTtl() { return layer1GroupsCacheTtl; }
    public void setLayer1GroupsCacheTtl(long layer1GroupsCacheTtl) { this.layer1GroupsCacheTtl = layer1GroupsCacheTtl; }
    public long getTimeout() { return timeout; }
    public void setTimeout(long timeout) { this.timeout = timeout; }
    public boolean isInsecureSkipTlsVerify() { return insecureSkipTlsVerify; }
    public void setInsecureSkipTlsVerify(boolean insecureSkipTlsVerify) { this.insecureSkipTlsVerify = insecureSkipTlsVerify; }
}
