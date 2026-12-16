# Security policy

## Sensitive output

Live AIxSec reports can contain tenant, subscription, identity, resource, network, diagnostic, Sentinel, Defender, and security-control identifiers. Do not commit live outputs. Store, transmit, retain, and delete them according to your organization's security policy.

The repository commits only an explicitly synthetic demonstration.

## Scanner guarantees

AIxSec:

- rejects mutating Azure CLI command families;
- rejects HTTP `PUT`, `PATCH`, and `DELETE`;
- permits POST only for Azure Resource Graph and Log Analytics query endpoints;
- validates pagination hosts;
- keeps access tokens in memory;
- does not retrieve secret/key values;
- excludes saved Sentinel KQL and telemetry payloads;
- does not invoke models or deploy resources.

## Reporting a vulnerability

Report vulnerabilities privately through the repository's GitHub security advisory workflow. Do not include live tenant identifiers, access tokens, secrets, keys, prompts, model responses, or customer data in a public issue.
