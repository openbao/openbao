/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { withFormFields } from 'vault/decorators/model-form-fields';
import lazyCapabilities, { apiPath } from 'vault/macros/lazy-capabilities';

@withFormFields()
export default class PkiConfigClusterModel extends Model {
  // This model uses the backend value as the model ID
  get useOpenAPI() {
    return true;
  }

  getHelpUrl(backendPath) {
    return `/v1/${backendPath}/config/cluster?help=1`;
  }

  @attr('string', {
    labelKey: 'pki.fields.mountApiPath',
    subTextKey: 'pki.subText.clusterPath',
  })
  path;
  @attr('string', {
    labelKey: 'pki.fields.aiaPath',
    subTextKey: 'pki.subText.aiaPath',
  })
  aiaPath;

  // this is for pki-only cluster config, not the universal OpenBao cluster
  @lazyCapabilities(apiPath`${'id'}/config/cluster`, 'id') clusterPath;

  get canSet() {
    return this.clusterPath.get('canUpdate') !== false;
  }
}
