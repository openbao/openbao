/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';

export default class KubernetesRoleEditRoute extends Route {
  @service store;
  @service secretMountPath;
  @service intl;

  model() {
    const backend = this.secretMountPath.get();
    const { name } = this.paramsFor('roles.role');
    return this.store.queryRecord('kubernetes/role', { backend, name });
  }

  setupController(controller, resolvedModel) {
    super.setupController(controller, resolvedModel);

    controller.breadcrumbs = [
      { label: resolvedModel.backend, route: 'overview', models: [resolvedModel.backend] },
      {
        label: this.intl.t('engines.kubernetesUi.breadcrumbs.roles'),
        route: 'roles',
        models: [resolvedModel.backend],
      },
      { label: resolvedModel.name, route: 'roles.role', models: [resolvedModel.backend, resolvedModel.name] },
      { label: this.intl.t('engines.kubernetesUi.breadcrumbs.edit') },
    ];
  }
}
