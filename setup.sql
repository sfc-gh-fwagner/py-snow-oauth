-- =====================================================
-- SERVICE USER SETUP FOR NON-INTERACTIVE PAT AUTHENTICATION
-- =====================================================

create or replace role my_app_role;
grant role accountadmin to role my_app_role;
grant role my_app_role to user <your_user>;


create or replace transient database oauth_test_db;

-- Step 2: Create network rule (REQUIRED for service users to use PAT)
CREATE OR REPLACE NETWORK RULE my_service_network_rule
    MODE = INGRESS
    TYPE = IPV4
    VALUE_LIST = ('0.0.0.0/0');  -- Restrict to your allowed IP ranges in production!

-- Step 3: Create network policy using the network rule
CREATE OR REPLACE NETWORK POLICY my_service_network_policy
    ALLOWED_NETWORK_RULE_LIST = ('my_service_network_rule');

-- Step 4: Create authentication policy for PAT (optional, for fine-tuning)
CREATE OR REPLACE AUTHENTICATION POLICY my_service_auth_policy
    AUTHENTICATION_METHODS = ('ALL')
    PAT_POLICY = (
        NETWORK_POLICY_EVALUATION = NOT_ENFORCED,
        MAX_EXPIRY_IN_DAYS = 365,
        DEFAULT_EXPIRY_IN_DAYS = 30
    )
    COMMENT = 'Auth policy for service user access';

-- Step 5: Apply network policy to service user
ALTER USER fwagner SET NETWORK_POLICY = my_service_network_policy;

-- Step 6: Apply authentication policy to service user
ALTER USER fwagner SET AUTHENTICATION POLICY my_service_auth_policy;

-- Step 7: Grant role to service user (must match ROLE_RESTRICTION in PAT)
GRANT ROLE my_app_role TO USER my_service_user;


-- =====================================================
-- SECURITY INTEGRATIONS FOR CUSTOM OAUTH CLIENTS
-- =====================================================

-- ===========================================
-- OPTION 1: SNOWFLAKE OAUTH (Custom Client)
-- ===========================================
-- Use when YOUR app handles the OAuth flow with Snowflake as the authorization server

CREATE OR REPLACE SECURITY INTEGRATION my_custom_oauth_client
    TYPE = OAUTH
    ENABLED = TRUE
    OAUTH_CLIENT = CUSTOM
    OAUTH_CLIENT_TYPE = 'PUBLIC'           -- 'CONFIDENTIAL' for server apps, 'PUBLIC' for mobile/desktop
    OAUTH_REDIRECT_URI = 'http://localhost:8000'
    OAUTH_ALLOW_NON_TLS_REDIRECT_URI = TRUE     -- Set TRUE only for dev/localhost
    OAUTH_ISSUE_REFRESH_TOKENS = TRUE
    OAUTH_REFRESH_TOKEN_VALIDITY = 7776000       -- 90 days (max), min is 86400 (1 day)
    OAUTH_ENFORCE_PKCE = FALSE                    -- Recommended for security
    OAUTH_USE_SECONDARY_ROLES = IMPLICIT
    PRE_AUTHORIZED_ROLES_LIST = ('MY_APP_ROLE')       -- Roles that don't require user consent
    OAUTH_SINGLE_USE_REFRESH_TOKENS_REQUIRED = TRUE
    COMMENT = 'Custom OAuth client for my application';

-- Get client ID and secret (required for token generation/refresh)
SELECT SYSTEM$SHOW_OAUTH_CLIENT_SECRETS('MY_CUSTOM_OAUTH_CLIENT');

-- View integration details
DESC SECURITY INTEGRATION my_custom_oauth_client
->> select 
object_construct(*)
from $1
where "property" in ('OAUTH_AUTHORIZATION_ENDPOINT', 'OAUTH_TOKEN_ENDPOINT', 'OAUTH_CLIENT_ID', 'OAUTH_REDIRECT_URI')
;


-- ===========================================
-- OPTION 2: EXTERNAL OAUTH (Custom IdP)
-- ===========================================
-- Use when authenticating via external identity provider (Auth0, Keycloak, custom server)

CREATE OR REPLACE SECURITY INTEGRATION my_external_oauth_custom
    TYPE = EXTERNAL_OAUTH
    ENABLED = TRUE
    EXTERNAL_OAUTH_TYPE = CUSTOM                 -- CUSTOM, OKTA, AZURE, or PING_FEDERATE
    EXTERNAL_OAUTH_ISSUER = 'https://your-idp.example.com'
    EXTERNAL_OAUTH_JWS_KEYS_URL = 'https://your-idp.example.com/.well-known/jwks.json'
    EXTERNAL_OAUTH_TOKEN_USER_MAPPING_CLAIM = 'sub'   -- or 'email', 'upn', etc.
    EXTERNAL_OAUTH_SNOWFLAKE_USER_MAPPING_ATTRIBUTE = 'LOGIN_NAME'  -- or 'EMAIL_ADDRESS'
    EXTERNAL_OAUTH_AUDIENCE_LIST = ('https://fb90025.snowflakecomputing.com')
    EXTERNAL_OAUTH_SCOPE_MAPPING_ATTRIBUTE = 'scp'   -- or 'scope'
    EXTERNAL_OAUTH_SCOPE_DELIMITER = ' '             -- space or comma depending on IdP
    EXTERNAL_OAUTH_ANY_ROLE_MODE = ENABLE            -- DISABLE, ENABLE, or ENABLE_FOR_PRIVILEGE
    EXTERNAL_OAUTH_ALLOWED_ROLES_LIST = ('PUBLIC', 'DATA_ANALYST')
    EXTERNAL_OAUTH_BLOCKED_ROLES_LIST = ('ACCOUNTADMIN', 'SECURITYADMIN')
    COMMENT = 'External OAuth integration for custom IdP';


-- ===========================================
-- OPTION 3: EXTERNAL OAUTH (Okta)
-- ===========================================
CREATE OR REPLACE SECURITY INTEGRATION my_okta_oauth
    TYPE = EXTERNAL_OAUTH
    ENABLED = TRUE
    EXTERNAL_OAUTH_TYPE = OKTA
    EXTERNAL_OAUTH_ISSUER = 'https://your-org.okta.com/oauth2/default'
    EXTERNAL_OAUTH_JWS_KEYS_URL = 'https://your-org.okta.com/oauth2/default/v1/keys'
    EXTERNAL_OAUTH_TOKEN_USER_MAPPING_CLAIM = 'sub'
    EXTERNAL_OAUTH_SNOWFLAKE_USER_MAPPING_ATTRIBUTE = 'LOGIN_NAME'
    EXTERNAL_OAUTH_AUDIENCE_LIST = ('https://fb90025.snowflakecomputing.com')
    COMMENT = 'Okta OAuth integration';


-- ===========================================
-- OPTION 4: EXTERNAL OAUTH (Azure AD / Entra ID)
-- ===========================================
CREATE OR REPLACE SECURITY INTEGRATION my_azure_oauth
    TYPE = EXTERNAL_OAUTH
    ENABLED = TRUE
    EXTERNAL_OAUTH_TYPE = AZURE
    EXTERNAL_OAUTH_ISSUER = 'https://sts.windows.net/<tenant-id>/'
    EXTERNAL_OAUTH_JWS_KEYS_URL = 'https://login.microsoftonline.com/<tenant-id>/discovery/v2.0/keys'
    EXTERNAL_OAUTH_TOKEN_USER_MAPPING_CLAIM = 'upn'
    EXTERNAL_OAUTH_SNOWFLAKE_USER_MAPPING_ATTRIBUTE = 'LOGIN_NAME'
    EXTERNAL_OAUTH_AUDIENCE_LIST = ('https://fb90025.snowflakecomputing.com')
    COMMENT = 'Azure AD/Entra ID OAuth integration';


-- View all OAuth integrations
SHOW SECURITY INTEGRATIONS LIKE '%oauth%';

-- =====================================================
-- TOKEN GENERATION (for Snowflake OAuth custom client)
-- =====================================================
-- 1. Authorization URL (user visits this):
--    https://<account>.snowflakecomputing.com/oauth/authorize
--      ?client_id=<client_id>
--      &response_type=code
--      &redirect_uri=<redirect_uri>
--      &scope=session:role:ACCOUNTADMIN
--      &code_challenge=<pkce_challenge>
--      &code_challenge_method=S256
--
-- 2. Exchange code for tokens (POST request):
--    POST https://<account>.snowflakecomputing.com/oauth/token-request
--    Content-Type: application/x-www-form-urlencoded
--    Authorization: Basic base64(client_id:client_secret)
--    
--    grant_type=authorization_code
--    &code=<authorization_code>
--    &redirect_uri=<redirect_uri>
--    &code_verifier=<pkce_verifier>
--
-- 3. Refresh token (non-interactive):
--    POST https://<account>.snowflakecomputing.com/oauth/token-request
--    Content-Type: application/x-www-form-urlencoded
--    Authorization: Basic base64(client_id:client_secret)
--    
--    grant_type=refresh_token
--    &refresh_token=<refresh_token>
