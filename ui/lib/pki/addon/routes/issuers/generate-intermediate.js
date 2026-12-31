/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';
import { withConfirmLeave } from 'core/decorators/confirm-leave';

@withConfirmLeave()
export default class PkiIssuersGenerateIntermediateRoute extends Route {
  @service intl;
  @service store;
  @service secretMountPath;

  model() {
    return this.store.createRecord('pki/action', { actionType: 'generate-csr' });
  }

  setupController(controller, resolvedModel) {
    super.setupController(controller, resolvedModel);
    controller.breadcrumbs = [
      { label: this.intl.t('secrets.tabLabel'), route: 'secrets', linkExternal: true },
      {
        label: this.secretMountPath.currentPath,
        route: 'overview',
        models: [this.secretMountPath.currentPath],
      },
      {
        label: this.intl.t('pki.issuers'),
        route: 'issuers.index',
        models: [this.secretMountPath.currentPath],
      },
      { label: this.intl.t('pki.breadcrumbs.generateCsr') },
    ];
  }
}
