# terraform-aws-waf-webaclv2

Terraform module to create an AWS WAF (WAFv2) web ACL for Application Load
Balancers or CloudFront distributions.

## Features

- AWS managed rule groups, with per-rule action overrides and scope-down
  statements
- Your own rule groups, referenced by ARN
- Rate limiting by IP, forwarded IP or custom keys
- Byte, regex, size, SQL injection, XSS, geo, IP set and label match rules
- AND, OR and NOT statements to combine matches
- Custom block responses, CAPTCHA and challenge actions
- Attach to one or many load balancers, or use with CloudFront
- Optional logging to Kinesis Data Firehose with redacted fields and filters

## Usage

```hcl
module "waf" {
  source = "github.com/cruxstack/terraform-aws-waf-webaclv2?ref=v1.x.x"

  name_prefix = "example"
  alb_arn     = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/example/1234567890abcdef"

  visibility_config = {
    metric_name = "example-waf"
  }

  rules = [
    {
      name            = "AWSManagedRulesCommonRuleSet"
      priority        = 1
      override_action = "none"

      managed_rule_group_statement = {
        name = "AWSManagedRulesCommonRuleSet"
      }

      visibility_config = {
        metric_name = "AWSManagedRulesCommonRuleSet"
      }
    },
  ]
}
```

The web ACL needs a `visibility_config`. Without a load balancer, set
`create_alb_association = false`.

For CloudFront, set `scope = "CLOUDFRONT"` and `create_alb_association = false`,
use an AWS provider in `us-east-1`, and pass `web_acl_arn` to the
distribution's `web_acl_id`.

## Inputs

| Name | Description | Type | Default | Required |
| --- | --- | --- | --- | --- |
| `name_prefix` | Name prefix used to create resources. | `string` | n/a | yes |
| `scope` | Specifies whether this is for an AWS CloudFront distribution or for a regional application. Valid values are CLOUDFRONT or REGIONAL. To work with CloudFront, you must also specify the region us-east-1 (N. Virginia) on the AWS provider. | `string` | `"REGIONAL"` | no |
| `allow_default_action` | Set to `true` for WAF to allow requests by default. Set to `false` for WAF to block requests by default. | `bool` | `true` | no |
| `visibility_config` | Visibility config for WAFv2 web acl. <https://www.terraform.io/docs/providers/aws/r/wafv2_web_acl.html#visibility-configuration> | `map(string)` | `{}` | no |
| `rules` | List of WAF rules. | `any` | `[]` | no |
| `custom_response_bodies` | Custom response bodies to be referenced on a per rule basis. <https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/wafv2_web_acl#custom-response-body> | `list(object)` | `[]` | no |
| `alb_arn` | Application Load Balancer ARN | `string` | `""` | no |
| `alb_arn_list` | Application Load Balancer ARN list | `list(string)` | `[]` | no |
| `create_alb_association` | Whether to create alb association with WAF web acl | `bool` | `true` | no |
| `create_logging_configuration` | Whether to create logging configuration in order to start logging from a WAFv2 Web ACL to Amazon Kinesis Data Firehose. | `bool` | `false` | no |
| `log_destination_configs` | The Amazon Kinesis Data Firehose Amazon Resource Name (ARNs) that you want to associate with the web ACL. Currently, only 1 ARN is supported. | `list(string)` | `[]` | no |
| `redacted_fields` | The parts of the request that you want to keep out of the logs. Up to 100 `redacted_fields` blocks are supported. | `any` | `[]` | no |
| `logging_filter` | A configuration block that specifies which web requests are kept in the logs and which are dropped. You can filter on the rule action and on the web request labels that were applied by matching rules during web ACL evaluation. | `any` | `{}` | no |
| `tags` | A map of tags (key-value pairs) passed to resources. | `map(string)` | `{}` | no |

See the [registry](https://registry.terraform.io/modules/cruxstack/waf-webaclv2/aws/latest?tab=inputs)
for every input.

## Outputs

| Name | Description |
| --- | --- |
| `web_acl_arn` | The ARN of the WAFv2 WebACL. |
| `web_acl_assoc_acl_arn` | The ARN of the Web ACL attached to the Web ACL Association |
| `web_acl_assoc_alb_list_acl_arn` | The ARN of the Web ACL attached to the Web ACL Association for the alb_list resource |
| `web_acl_assoc_alb_list_id` | The ID of the Web ACL Association for the alb_list resource |
| `web_acl_assoc_alb_list_resource_arn` | The ARN of the ALB attached to the Web ACL Association for the alb_list resource |
| `web_acl_assoc_id` | The ID of the Web ACL Association |
| `web_acl_assoc_resource_arn` | The ARN of the ALB attached to the Web ACL Association |
| `web_acl_capacity` | The web ACL capacity units (WCUs) currently being used by this web ACL. |
| `web_acl_id` | The ID of the WAFv2 WebACL. |
| `web_acl_logging_configuration_id` | The ID of the Web ACL logging configuration resource |
| `web_acl_name` | The name of the WAFv2 WebACL. |
| `web_acl_rule_names` | List of created rule names |
| `web_acl_visibility_config_name` | The web ACL visibility config name |

## Rules

Each item in `rules` is one rule. It needs a `name`, a `priority`, a
`visibility_config` and one statement:

- `managed_rule_group_statement` or `rule_group_reference_statement`, with
  `override_action` set to `none` or `count`
- `byte_match_statement`, `regex_match_statement`,
  `regex_pattern_set_reference_statement`, `size_constraint_statement`,
  `sqli_match_statement`, `xss_match_statement`, `geo_match_statement`,
  `ip_set_reference_statement`, `label_match_statement`,
  `rate_based_statement`, `and_statement`, `or_statement` or `not_statement`,
  with `action` set to `allow`, `block`, `count`, `captcha` or `challenge`

A rule can also set `rule_labels`, and a `block` rule can set
`custom_response` with `response_code`, `custom_response_body_key` and
`response_headers`.

Statements follow the
[`aws_wafv2_web_acl`](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/wafv2_web_acl)
arguments, with these differences:

- Repeated blocks are lists with plural names, such as
  `rule_action_overrides`, `custom_keys`, and the `statements` of
  `and_statement` and `or_statement`.
- A statement's text transformation is set with `priority` and `type` on the
  statement itself.
- Match fields that take no arguments, such as `uri_path` and `body`, take the
  string `"{}"`.

Some common rules:

```hcl
rules = [
  {
    name            = "AWSManagedRulesCommonRuleSet"
    priority        = 1
    override_action = "none"

    managed_rule_group_statement = {
      name = "AWSManagedRulesCommonRuleSet"
      rule_action_overrides = [
        { name = "SizeRestrictions_BODY", action_to_use = { count = {} } },
      ]
    }

    visibility_config = { metric_name = "AWSManagedRulesCommonRuleSet" }
  },
  {
    name     = "rate-limit-api"
    priority = 2
    action   = "block"

    rate_based_statement = {
      limit              = 1000
      aggregate_key_type = "IP"

      scope_down_statement = {
        byte_match_statement = {
          field_to_match        = { uri_path = "{}" }
          positional_constraint = "STARTS_WITH"
          search_string         = "/api/"
          priority              = 0
          type                  = "NONE"
        }
      }
    }

    visibility_config = { metric_name = "rate-limit-api" }
  },
  {
    name     = "block-countries"
    priority = 3
    action   = "block"

    custom_response = {
      response_code = 451
    }

    geo_match_statement = {
      country_codes = ["KP", "IR"]
    }

    visibility_config = { metric_name = "block-countries" }
  },
  {
    name     = "block-bad-bots"
    priority = 4
    action   = "block"

    regex_pattern_set_reference_statement = {
      arn            = aws_wafv2_regex_pattern_set.bad_bots.arn
      field_to_match = { single_header = { name = "user-agent" } }
      priority       = 0
      type           = "LOWERCASE"
    }

    visibility_config = { metric_name = "block-bad-bots" }
  },
  {
    name            = "shared-rules"
    priority        = 5
    override_action = "none"

    rule_group_reference_statement = {
      arn = aws_wafv2_rule_group.shared.arn
    }

    visibility_config = { metric_name = "shared-rules" }
  },
]
```

## Logging

Set `create_logging_configuration = true` and pass a Kinesis Data Firehose
stream ARN in `log_destination_configs`. AWS requires the stream name to start
with `aws-waf-logs-`; see the
[WAF logging docs](https://docs.aws.amazon.com/waf/latest/developerguide/logging.html).

## Acknowledgment

This module was first derived from
[uMotif's terraform-aws-waf-webaclv2](https://github.com/umotif-public/terraform-aws-waf-webaclv2).
It has since been changed and refactored a great deal.

## License

Apache-2.0. See [LICENSE](LICENSE).
