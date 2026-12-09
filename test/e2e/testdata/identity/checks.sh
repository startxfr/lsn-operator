#!/bin/sh
# Checks of the managed identity e2e test, run in the platform namespace by a Job (curl
# image), against the Keycloak Service. MODE=login: a test user signs in with a password
# grant on a test client, and the Docs client authenticates with the secret of its
# connection Secret. MODE=delete-docs-client: delete the Docs client, as in the console.
# MODE=delete-client and MODE=client-absent: delete the client CLIENT, or check that it is
# not in the realm.
# Environment: KC (Keycloak URL), REALM, OP_ID and OP_SECRET (the lsn-operator client),
# DOCS_ID and DOCS_SECRET (the Docs client). Prints OK or FAIL lines, then ALL CHECKS PASSED.
set -u
fail() { echo "FAIL $*"; exit 1; }
# field prints the first value of a string field of a JSON answer.
field() { grep -o "\"$1\":\"[^\"]*\"" | head -1 | sed 's/^.*:"//; s/"$//'; }

op=$(curl -s -d grant_type=client_credentials -d "client_id=$OP_ID" --data-urlencode "client_secret=$OP_SECRET" \
  "$KC/realms/master/protocol/openid-connect/token" | field access_token)
[ -n "$op" ] || fail "no token for the lsn-operator client"
admin() { curl -s -H "Authorization: Bearer $op" -H 'Content-Type: application/json' "$@"; }

case "${MODE:-login}" in
login)
  code=$(admin -o /dev/null -w '%{http_code}' -X POST "$KC/admin/realms/$REALM/users" -d \
    '{"username":"e2e","email":"e2e@example.com","emailVerified":true,"enabled":true,"firstName":"E","lastName":"Two",
      "credentials":[{"type":"password","value":"e2e-password","temporary":false}]}')
  case "$code" in 201|409) echo "OK test user ($code)";; *) fail "create the test user: $code";; esac
  code=$(admin -o /dev/null -w '%{http_code}' -X POST "$KC/admin/realms/$REALM/clients" -d \
    '{"clientId":"e2e-login","publicClient":true,"directAccessGrantsEnabled":true,"standardFlowEnabled":false}')
  case "$code" in 201|409) echo "OK test client ($code)";; *) fail "create the test client: $code";; esac
  token=$(curl -s -d grant_type=password -d client_id=e2e-login -d username=e2e -d password=e2e-password -d scope=openid \
    "$KC/realms/$REALM/protocol/openid-connect/token" | field access_token)
  [ -n "$token" ] || fail "no token for the test user"
  email=$(curl -s -H "Authorization: Bearer $token" "$KC/realms/$REALM/protocol/openid-connect/userinfo" | field email)
  [ "$email" = "e2e@example.com" ] || fail "userinfo: $email"
  echo "OK sign-in of the test user (userinfo $email)"
  # The Docs client has neither a service account nor direct grants: with the right
  # secret Keycloak answers unauthorized_client, with a wrong one invalid_client.
  answer=$(curl -s -d grant_type=client_credentials -d "client_id=$DOCS_ID" --data-urlencode "client_secret=$DOCS_SECRET" \
    "$KC/realms/$REALM/protocol/openid-connect/token" | field error)
  [ "$answer" = unauthorized_client ] || fail "the Docs client secret: $answer"
  echo "OK the Docs client authenticates with its connection Secret"
  ;;
delete-client)
  id=$(admin "$KC/admin/realms/$REALM/clients?clientId=$CLIENT" | field id)
  [ -n "$id" ] || fail "no client $CLIENT"
  code=$(admin -o /dev/null -w '%{http_code}' -X DELETE "$KC/admin/realms/$REALM/clients/$id")
  [ "$code" = 204 ] || fail "delete the client $CLIENT: $code"
  echo "OK the client $CLIENT is deleted"
  ;;
client-absent)
  id=$(admin "$KC/admin/realms/$REALM/clients?clientId=$CLIENT" | field id)
  [ -z "$id" ] || fail "the client $CLIENT is still in the realm"
  echo "OK the client $CLIENT is not in the realm"
  ;;
flow-order)
  # The steps of the first broker login flow with their priorities, in the order that
  # Keycloak lists them (no secret).
  admin "$KC/admin/realms/$REALM/authentication/flows/lsn%20first%20broker%20login/executions" |
    grep -oE '"(displayName|level|priority)":[^,}]*' | sed 's/^/STEP /'
  echo "OK the steps of the flow are listed"
  ;;
delete-docs-client)
  id=$(admin "$KC/admin/realms/$REALM/clients?clientId=docs" | field id)
  [ -n "$id" ] || fail "no Docs client"
  code=$(admin -o /dev/null -w '%{http_code}' -X DELETE "$KC/admin/realms/$REALM/clients/$id")
  [ "$code" = 204 ] || fail "delete the Docs client: $code"
  echo "OK the Docs client is deleted"
  ;;
esac
echo "ALL CHECKS PASSED"
