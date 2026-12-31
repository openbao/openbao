/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { capitalize } from '@ember/string';
import { inject as service } from '@ember/service';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { withModelValidations } from 'vault/decorators/model-validations';
import { isPresent } from '@ember/utils';

const METHOD_PROPS = {
  common: [],
  duo: ['username_format', 'secret_key', 'integration_key', 'api_hostname', 'push_info', 'use_passcode'],
  okta: ['username_format', 'mount_accessor', 'org_name', 'api_token', 'base_url', 'primary_email'],
  totp: ['issuer', 'period', 'key_size', 'qr_size', 'algorithm', 'digits', 'skew', 'max_validation_attempts'],
  pingid: [
    'username_format',
    'settings_file_base64',
    'use_signature',
    'idp_url',
    'admin_url',
    'authenticator_url',
    'org_alias',
  ],
};

const REQUIRED_PROPS = {
  duo: ['secret_key', 'integration_key', 'api_hostname'],
  okta: ['org_name', 'api_token'],
  totp: ['issuer'],
  pingid: ['settings_file_base64'],
};

const REQUIRED_FIELD_KEYS = {
  secret_key: 'mfa.validation.fields.secretKey',
  integration_key: 'mfa.validation.fields.integrationKey',
  api_hostname: 'mfa.validation.fields.apiHostname',
  org_name: 'mfa.validation.fields.orgName',
  api_token: 'mfa.validation.fields.apiToken',
  issuer: 'mfa.validation.fields.issuer',
  settings_file_base64: 'mfa.validation.fields.settingsFileBase64',
};

const validators = Object.keys(REQUIRED_PROPS).reduce((obj, type) => {
  REQUIRED_PROPS[type].forEach((prop) => {
    obj[`${prop}`] = [
      {
        message: (model) =>
          model.intl.t('mfa.validation.required', {
            field: model.intl.t(REQUIRED_FIELD_KEYS[prop]),
          }),
        validator(model) {
          return model.type === type ? isPresent(model[prop]) : true;
        },
      },
    ];
  });
  return obj;
}, {});

@withModelValidations(validators)
export default class MfaMethod extends Model {
  @service intl;

  // common
  @attr('string') type;
  @attr('string', {
    labelKey: 'mfa.fields.usernameFormat',
    subTextKey: 'mfa.fields.usernameFormatSubText',
  })
  username_format;
  @attr('string', {
    labelKey: 'mfa.fields.namespaceId',
  })
  namespace_id;
  @attr('string', {
    labelKey: 'mfa.fields.mountAccessor',
  })
  mount_accessor;

  // PING ID
  @attr('string', {
    labelKey: 'mfa.fields.settingsFile',
    subTextKey: 'mfa.fields.settingsFileSubText',
  })
  settings_file_base64;
  @attr('boolean', {
    labelKey: 'mfa.fields.useSignature',
  })
  use_signature;
  @attr('string', {
    labelKey: 'mfa.fields.idpUrl',
  })
  idp_url;
  @attr('string', {
    labelKey: 'mfa.fields.adminUrl',
  })
  admin_url;
  @attr('string', {
    labelKey: 'mfa.fields.authenticatorUrl',
  })
  authenticator_url;
  @attr('string', {
    labelKey: 'mfa.fields.orgAlias',
  })
  org_alias;

  // OKTA
  @attr('string', {
    labelKey: 'mfa.fields.orgName',
    subTextKey: 'mfa.fields.orgNameSubText',
  })
  org_name;
  @attr('string', {
    labelKey: 'mfa.fields.apiToken',
  })
  api_token;
  @attr('string', {
    labelKey: 'mfa.fields.baseUrl',
    subTextKey: 'mfa.fields.baseUrlSubText',
  })
  base_url;
  @attr('boolean', {
    labelKey: 'mfa.fields.primaryEmail',
  })
  primary_email;

  // DUO
  @attr('string', {
    labelKey: 'mfa.fields.secretKey',
    sensitive: true,
  })
  secret_key;
  @attr('string', {
    labelKey: 'mfa.fields.integrationKey',
    sensitive: true,
  })
  integration_key;
  @attr('string', {
    labelKey: 'mfa.fields.apiHostname',
  })
  api_hostname;
  @attr('string', {
    labelKey: 'mfa.fields.pushInfo',
    subTextKey: 'mfa.fields.pushInfoSubText',
  })
  push_info;
  @attr('boolean', {
    labelKey: 'mfa.fields.usePasscode',
    subTextKey: 'mfa.fields.usePasscodeSubText',
  })
  use_passcode;

  // TOTP
  @attr('string', {
    labelKey: 'mfa.fields.issuer',
    subTextKey: 'mfa.fields.issuerSubText',
  })
  issuer;
  @attr({
    labelKey: 'mfa.fields.period',
    editType: 'ttl',
    helperTextKey: 'mfa.fields.periodSubText',
    hideToggle: true,
    defaultValue: 30, // API accepts both an integer as seconds and sting with unit e.g 30 || '30s'
  })
  period;
  @attr('number', {
    labelKey: 'mfa.fields.keySize',
    subTextKey: 'mfa.fields.keySizeSubText',
  })
  key_size;
  @attr('number', {
    labelKey: 'mfa.fields.qrSize',
    subTextKey: 'mfa.fields.qrSizeSubText',
  })
  qr_size;
  @attr('string', {
    labelKey: 'mfa.fields.algorithm',
    editType: 'radio',
    possibleValues: ['SHA1', 'SHA256', 'SHA512'],
    subTextKey: 'mfa.fields.algorithmSubText',
  })
  algorithm;
  @attr('number', {
    labelKey: 'mfa.fields.digits',
    editType: 'radio',
    possibleValues: [6, 8],
    subTextKey: 'mfa.fields.digitsSubText',
  })
  digits;
  @attr('number', {
    labelKey: 'mfa.fields.skew',
    editType: 'radio',
    possibleValues: [0, 1],
    subTextKey: 'mfa.fields.skewSubText',
  })
  skew;
  @attr('number', {
    labelKey: 'mfa.fields.maxValidationAttempts',
  })
  max_validation_attempts;

  get name() {
    return this.type === 'totp' ? this.type.toUpperCase() : capitalize(this.type);
  }

  get formFields() {
    return [...METHOD_PROPS.common, ...METHOD_PROPS[this.type]];
  }

  get attrs() {
    return expandAttributeMeta(this, this.formFields).map((attr) => {
      const { labelKey, helpTextKey, subTextKey, helperTextKey } = attr.options || {};
      if (!labelKey && !helpTextKey && !subTextKey && !helperTextKey) {
        return attr;
      }
      return {
        ...attr,
        options: {
          ...attr.options,
          label: labelKey ? this.intl.t(labelKey) : attr.options.label,
          helpText: helpTextKey ? this.intl.t(helpTextKey) : attr.options.helpText,
          subText: subTextKey ? this.intl.t(subTextKey) : attr.options.subText,
          helperTextEnabled: helperTextKey ? this.intl.t(helperTextKey) : attr.options.helperTextEnabled,
        },
      };
    });
  }
}
