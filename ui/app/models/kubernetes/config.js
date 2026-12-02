/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { withFormFields } from 'vault/decorators/model-form-fields';
import { withModelValidations } from 'vault/decorators/model-validations';

const validations = {
  kubernetesHost: [
    {
      validator: (model) => (model.disableLocalCaJwt && !model.kubernetesHost ? false : true),
      message: (model) => model.intl.t('engines.kubernetesUi.hostRequired'),
    },
  ],
};
@withModelValidations(validations)
@withFormFields(['kubernetesHost', 'serviceAccountJwt', 'kubernetesCaCert'])
export default class KubernetesConfigModel extends Model {
  @service intl;

  @attr('string') backend; // dynamic path of secret -- set on response from value passed to queryRecord
  @attr('string', {
    labelKey: 'engines.kubernetesHost',
    subTextKey: 'engines.kubernetesUi.hostSubText',
  })
  kubernetesHost;
  @attr('string', {
    labelKey: 'engines.kubernetesUi.serviceAccountJwt',
    subTextKey: 'engines.kubernetesUi.serviceAccountJwtSubText',
  })
  serviceAccountJwt;
  @attr('string', {
    labelKey: 'engines.kubernetesUi.caCertificate',
    subTextKey: 'engines.kubernetesUi.caCertificateSubText',
    editType: 'textarea',
  })
  kubernetesCaCert;
  @attr('boolean', { defaultValue: false }) disableLocalCaJwt;
}
