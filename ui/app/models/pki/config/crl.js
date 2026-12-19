/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { withFormFields } from 'vault/decorators/model-form-fields';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';

const formFieldGroups = [
  {
    'Certificate Revocation List (CRL)': ['expiry', 'autoRebuildGracePeriod', 'deltaRebuildInterval'],
  },
  {
    'Online Certificate Status Protocol (OCSP)': ['ocspExpiry'],
  },
];
@withFormFields(null, formFieldGroups)
export default class PkiConfigCrlModel extends Model {
  // This model uses the backend value as the model ID

  @attr('boolean') autoRebuild;
  @attr('string', {
    labelKey: 'pki.fields.autoRebuildOn',
    labelDisabledKey: 'pki.labelsDisabled.autoRebuildOff',
    mapToBoolean: 'autoRebuild',
    isOppositeValue: false,
    editType: 'ttl',
    helperTextEnabledKey: 'pki.helperText.autoRebuildGracePeriodEnabled',
    helperTextDisabledKey: 'pki.helperText.autoRebuildGracePeriodDisabled',
  })
  autoRebuildGracePeriod;

  @attr('boolean') enableDelta;
  @attr('string', {
    labelKey: 'pki.fields.deltaCrlBuildingOn',
    labelDisabledKey: 'pki.labelsDisabled.deltaCrlBuildingOff',
    mapToBoolean: 'enableDelta',
    isOppositeValue: false,
    editType: 'ttl',
    helperTextEnabledKey: 'pki.helperText.deltaRebuildIntervalEnabled',
    helperTextDisabledKey: 'pki.helperText.deltaRebuildIntervalDisabled',
  })
  deltaRebuildInterval;

  @attr('boolean') disable;
  @attr('string', {
    labelKey: 'pki.fields.expiry',
    labelDisabledKey: 'pki.labelsDisabled.noExpiry',
    mapToBoolean: 'disable',
    isOppositeValue: true,
    editType: 'ttl',
    helperTextDisabledKey: 'pki.helperText.expiryDisabled',
    helperTextEnabledKey: 'pki.helperText.expiryEnabled',
  })
  expiry;

  @attr('boolean') ocspDisable;
  @attr('string', {
    labelKey: 'pki.fields.ocspResponderApisEnabled',
    labelDisabledKey: 'pki.labelsDisabled.ocspResponderApisDisabled',
    mapToBoolean: 'ocspDisable',
    isOppositeValue: true,
    editType: 'ttl',
    helperTextEnabledKey: 'pki.helperText.ocspExpiryEnabled',
    helperTextDisabledKey: 'pki.helperText.ocspExpiryDisabled',
  })
  ocspExpiry;

  @lazyCapabilities(apiPath`${'id'}/config/crl`, 'id') crlPath;

  get canSet() {
    return this.crlPath.get('canUpdate') !== false;
  }
}
