#!/bin/sh
# Makes the certificates the TLS tests use (valid for a hundred years): a P-384 root, an RSA authority under it,
# and under that an RSA and a P-256 server certificate for localhost, plus a P-384 server certificate signed by
# the root directly and one for another name, and an authority with name constraints and servers under it. Run in this folder; needs openssl.
set -eu
ext() { printf 'basicConstraints=critical,CA:%s\nkeyUsage=critical,%s\n%s\n' "$1" "$2" "${3:-}" > ext.cnf; }
openssl ecparam -name secp384r1 -genkey -noout -out root.key
openssl req -x509 -new -key root.key -sha384 -days 36500 -subj "/CN=Cascade Test Root" -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out root.pem
openssl genrsa -out authority.key 2048 2>/dev/null
openssl req -new -key authority.key -subj "/CN=Cascade Test Authority" -out authority.csr
ext "TRUE,pathlen:0" "keyCertSign,cRLSign"
openssl x509 -req -in authority.csr -CA root.pem -CAkey root.key -CAcreateserial -sha384 -days 36500 -extfile ext.cnf -out authority.pem 2>/dev/null
leaf() { # name keyfile signer signerkey hash names
  openssl req -new -key "$2" -subj "/CN=$1" -out "$1.csr"
  ext FALSE digitalSignature "extendedKeyUsage=serverAuth
subjectAltName=$6"
  openssl x509 -req -in "$1.csr" -CA "$3" -CAkey "$4" -CAcreateserial "-$5" -days 36500 -extfile ext.cnf -out "$1.pem" 2>/dev/null
}
openssl genrsa -out rsa.key 2048 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out p256.key
openssl ecparam -name secp384r1 -genkey -noout -out p384.key
leaf rsa rsa.key authority.pem authority.key sha256 "DNS:localhost,IP:127.0.0.1"
leaf p256 p256.key authority.pem authority.key sha512 "DNS:localhost,DNS:*.example.test"
leaf p384 p384.key root.pem root.key sha256 "DNS:localhost"
leaf other p256.key authority.pem authority.key sha256 "DNS:elsewhere.test"
openssl pkcs8 -topk8 -nocrypt -in p256.key -out p256.p8.pem
cat rsa.pem authority.pem > rsa-chain.pem
cat p256.pem authority.pem > p256-chain.pem
cat other.pem authority.pem > other-chain.pem
# An authority under the root that may only issue for example.test (but not bad.example.test) and 10.0.0.0/8,
# and servers inside and outside those limits.
openssl ecparam -name prime256v1 -genkey -noout -out limited.key
openssl req -new -key limited.key -subj "/CN=Cascade Limited Authority" -out limited.csr
ext TRUE "keyCertSign,cRLSign" "nameConstraints=critical,permitted;DNS:example.test,permitted;IP:10.0.0.0/255.0.0.0,excluded;DNS:bad.example.test"
openssl x509 -req -in limited.csr -CA root.pem -CAkey root.key -CAcreateserial -sha256 -days 36500 -extfile ext.cnf -out limited.pem 2>/dev/null
leaf inside p256.key limited.pem limited.key sha256 "DNS:www.example.test,IP:10.1.2.3"
leaf outside p256.key limited.pem limited.key sha256 "DNS:www.other.test"
leaf excluded p256.key limited.pem limited.key sha256 "DNS:bad.example.test"
leaf wildcard p256.key limited.pem limited.key sha256 "DNS:*.example.test"
leaf address p256.key limited.pem limited.key sha256 "DNS:www.example.test,IP:192.168.0.1"
for name in inside outside excluded wildcard address; do cat "$name.pem" limited.pem > "$name-limited.pem"; done
rm -f inside.pem outside.pem excluded.pem wildcard.pem address.pem
rm -f ./*.csr ./*.srl ext.cnf
