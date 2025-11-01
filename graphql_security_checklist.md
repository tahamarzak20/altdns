# GraphQL Security Testing Checklist

## After IDORs - What's Next?

### 1. **Introspection & Information Disclosure**
- [ ] Check if introspection is enabled
- [ ] Extract full schema (types, queries, mutations, subscriptions)
- [ ] Look for hidden/undocumented fields and mutations
- [ ] Check for sensitive field names (password, token, secret, internal, admin)
- [ ] Look for deprecated fields that might still work

### 2. **Authentication & Authorization**
- [ ] Test queries without authentication tokens
- [ ] Test with expired/invalid tokens
- [ ] Check if mutations require different auth than queries
- [ ] Test field-level authorization bypass
- [ ] Try accessing admin-only fields as regular user
- [ ] Test subscription authentication

### 3. **Injection Attacks**
- [ ] SQL Injection in arguments
- [ ] NoSQL Injection in filters
- [ ] OS Command Injection
- [ ] LDAP Injection
- [ ] Template Injection in string fields
- [ ] XSS in returned data (stored)

### 4. **Batching & Rate Limiting**
- [ ] Send multiple queries in one request (query batching)
- [ ] Test for rate limiting bypass via batching
- [ ] Alias-based batching attacks
- [ ] Array-based batching attacks

### 5. **Denial of Service**
- [ ] Deeply nested queries (query depth attack)
- [ ] Circular query fragments
- [ ] Field duplication (query width attack)
- [ ] Expensive queries with large limits
- [ ] Recursive fragments

### 6. **Business Logic Flaws**
- [ ] Negative quantities in mutations
- [ ] Race conditions in mutations
- [ ] State manipulation (order of operations)
- [ ] Price manipulation
- [ ] Quantity manipulation
- [ ] Bypass payment flows

### 7. **Information Leakage**
- [ ] Verbose error messages
- [ ] Stack traces in responses
- [ ] Database errors revealing structure
- [ ] Timing attacks for user enumeration
- [ ] Different responses for valid/invalid data

### 8. **Advanced Techniques**
- [ ] Field suggestions (typo in field names)
- [ ] Mutation chaining
- [ ] Subscription hijacking
- [ ] CSRF on mutations
- [ ] CORS misconfiguration
- [ ] HTTP verb tampering (POST vs GET)

### 9. **Schema Probing**
- [ ] Fuzz field names for hidden fields
- [ ] Test all mutations (create, update, delete)
- [ ] Check for file upload mutations
- [ ] Look for export/import functionality
- [ ] Test admin/internal mutations

### 10. **Data Exposure**
- [ ] Over-fetching data (request more than needed)
- [ ] Pagination bypass (large limits)
- [ ] Filter bypass (empty filters, null values)
- [ ] Aggregation queries for data mining
- [ ] Relationship traversal for unauthorized data

## Tools to Use
- InQL Scanner (Burp Extension)
- GraphQL Voyager (schema visualization)
- BatchQL (batching attacks)
- GraphQLmap
- Commix (for injection)
- Custom Python scripts (see graphql_toolkit.py)
