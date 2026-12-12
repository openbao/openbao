/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';
import { withConfig } from '../decorators/fetch-config';

@withConfig()
export default class KubernetesConfigureRoute extends Route {
  @service store;
  @service secretMountPath;
  @service intl;

  async model() {
    const backend = this.secretMountPath.get();
    return this.configModel || this.store.createRecord('kubernetes/config', { backend });
  }

  setupController(controller, resolvedModel) {
    super.setupController(controller, resolvedModel);

    controller.breadcrumbs = [
      {
        label: this.intl.t('engines.kubernetesUi.breadcrumbs.secrets'),
        route: 'secrets',
        linkExternal: true,
      },
      { label: resolvedModel.backend, route: 'overview', models: [resolvedModel.backend] },
      { label: this.intl.t('engines.kubernetesUi.breadcrumbs.configure') },
    ];
  }
}
