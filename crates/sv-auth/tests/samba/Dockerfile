# Throw-away Samba Active Directory for the LDAP tests of sv-auth. Test data only.
# tests/ldap_ad.rs provisions the domain and starts samba through "docker exec".
FROM alpine:latest
RUN apk add --no-cache samba-dc krb5 openssl
CMD ["sleep", "3600"]
