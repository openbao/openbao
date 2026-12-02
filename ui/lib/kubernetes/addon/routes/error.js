/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';

export default class KubernetesErrorRoute extends Route {
  @service secretMountPath;
  @service intl;

  setupController(controller) {
    super.setupController(...arguments);
    controller.breadcrumbs = [
      {
        label: this.intl.t('engines.kubernetesUi.breadcrumbs.secrets'),
        route: 'secrets',
        linkExternal: true,
      },
      {
        label: this.secretMountPath.currentPath,
        route: 'overview',
        models: [this.secretMountPath.currentPath],
      },
    ];
    controller.backend = this.modelFor('application');
  }
}
