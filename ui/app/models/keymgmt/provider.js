/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { tracked } from '@glimmer/tracking';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields } from 'vault/utils/translate-model-fields';
import { withModelValidations } from 'vault/decorators/model-validations';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';
import { inject as service } from '@ember/service';

const CRED_PROPS = {
  azurekeyvault: ['client_id', 'client_secret', 'tenant_id'],
  awskms: ['access_key', 'secret_key', 'session_token', 'endpoint'],
  gcpckms: ['service_account_file'],
};

const OPTIONAL_CRED_PROPS = ['session_token', 'endpoint'];

// since we have dynamic credential attributes based on provider we need a dynamic presence validator
// add validators for all cred props and return true for value if not associated with selected provider
const REQUIRED_FIELD_KEYS = {
  client_id: 'clientId',
  client_secret: 'clientSecret',
  tenant_id: 'tenantId',
  access_key: 'accessKey',
  secret_key: 'secretKey',
  service_account_file: 'serviceAccountFile',
};

const credValidators = Object.keys(CRED_PROPS).reduce((obj, providerKey) => {
  CRED_PROPS[providerKey].forEach((prop) => {
    if (!OPTIONAL_CRED_PROPS.includes(prop)) {
      obj[`credentials.${prop}`] = [
        {
          message: (model) =>
            model.intl.t('engines.keymgmtUi.credentialRequired', {
              field: model.intl.t(`engines.keymgmtUi.credentialFields.${REQUIRED_FIELD_KEYS[prop]}`),
            }),
          validator(model) {
            return model.credentialProps.includes(prop) ? model.credentials[prop] : true;
          },
        },
      ];
    }
  });
  return obj;
}, {});

const validations = {
  name: [{ type: 'presence', message: (model) => model.intl.t('engines.keymgmtUi.providerNameRequired') }],
  keyCollection: [
    { type: 'presence', message: (model) => model.intl.t('engines.keymgmtUi.keyVaultNameRequired') },
  ],
  ...credValidators,
};

@withModelValidations(validations)
export default class KeymgmtProviderModel extends Model {
  @service store;
  @service intl;
  @attr('string') backend;
  @attr('string', {
    labelKey: 'engines.keymgmtUi.providerName',
    subTextKey: 'engines.keymgmtUi.providerNameSubText',
  })
  name;

  @attr('string', {
    labelKey: 'engines.keymgmtUi.providerType',
    subTextKey: 'engines.keymgmtUi.providerTypeSubText',
    possibleValues: [
      { value: 'azurekeyvault', displayNameKey: 'engines.keymgmtUi.typeAzureKeyVault' },
      { value: 'awskms', displayNameKey: 'engines.keymgmtUi.typeAwsKms' },
      { value: 'gcpckms', displayNameKey: 'engines.keymgmtUi.typeGcpKms' },
    ],
    noDefault: true,
  })
  provider;

  @attr('string', {
    labelKey: 'engines.keymgmtUi.keyVaultInstanceName',
    subTextKey: 'engines.keymgmtUi.keyVaultInstanceNameSubText',
  })
  keyCollection;

  idPrefix = 'provider/';
  type = 'provider';

  @tracked keys = [];
  @tracked credentials = null; // never returned from API -- set only during create/edit

  get icon() {
    return {
      azurekeyvault: 'azure-color',
      awskms: 'aws-color',
      gcpckms: 'gcp-color',
    }[this.provider];
  }
  get typeName() {
    return {
      azurekeyvault: this.intl.t('engines.keymgmtUi.typeAzureKeyVault'),
      awskms: this.intl.t('engines.keymgmtUi.typeAwsKms'),
      gcpckms: this.intl.t('engines.keymgmtUi.typeGcpKms'),
    }[this.provider];
  }
  get showFields() {
    const attrs = translateModelFields(expandAttributeMeta(this, ['name', 'keyCollection']), this.intl);
    attrs.splice(1, 0, {
      hasBlock: true,
      label: this.intl.t('engines.keymgmtUi.providerType'),
      value: this.typeName,
      icon: this.icon,
    });
    const l = this.keys.length;
    const value = l
      ? this.intl.t('engines.keymgmtUi.keysCount', { count: l })
      : this.canListKeys
        ? this.intl.t('common.none')
        : this.intl.t('engines.keymgmtUi.noPermissionListKeys');
    attrs.push({ hasBlock: true, isLink: l, label: this.intl.t('engines.keymgmtUi.keysTab'), value });
    return attrs;
  }
  get credentialProps() {
    if (!this.provider) return [];
    return CRED_PROPS[this.provider];
  }
  get credentialFields() {
    const [creds, fields] = this.credentialProps.reduce(
      ([creds, fields], prop) => {
        creds[prop] = null;
        const field = {
          name: `credentials.${prop}`,
          type: 'string',
          options: {
            label: this.intl.t(`engines.keymgmtUi.credentialFields.${REQUIRED_FIELD_KEYS[prop]}`),
          },
        };
        if (prop === 'service_account_file') {
          field.options.subText = this.intl.t('engines.keymgmtUi.serviceAccountFileSubText');
        }
        fields.push(field);
        return [creds, fields];
      },
      [{}, []]
    );
    this.credentials = creds;
    return fields;
  }
  get createFields() {
    return translateModelFields(expandAttributeMeta(this, ['provider', 'name', 'keyCollection']), this.intl);
  }

  async fetchKeys(page) {
    if (this.canListKeys === false) {
      this.keys = [];
    } else {
      // try unless capabilities returns false
      try {
        this.keys = await this.store.lazyPaginatedQuery('keymgmt/key', {
          backend: this.backend,
          provider: this.name,
          responsePath: 'data.keys',
          page,
        });
      } catch (error) {
        this.keys = [];
        if (error.httpStatus !== 404) {
          throw error;
        }
      }
    }
  }

  @lazyCapabilities(apiPath`${'backend'}/kms/${'id'}`, 'backend', 'id') providerPath;
  @lazyCapabilities(apiPath`${'backend'}/kms`, 'backend') providersPath;
  @lazyCapabilities(apiPath`${'backend'}/kms/${'id'}/key`, 'backend', 'id') providerKeysPath;

  get canCreate() {
    return this.providerPath.get('canCreate');
  }
  get canDelete() {
    return this.providerPath.get('canDelete');
  }
  get canEdit() {
    return this.providerPath.get('canUpdate');
  }
  get canRead() {
    return this.providerPath.get('canRead');
  }
  get canList() {
    return this.providersPath.get('canList');
  }
  get canListKeys() {
    return this.providerKeysPath.get('canList');
  }
  get canCreateKeys() {
    return this.providerKeysPath.get('canCreate');
  }
}
