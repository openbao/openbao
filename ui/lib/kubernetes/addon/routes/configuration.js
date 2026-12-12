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

  model() {
    // in case of any error other than 404 we want to display that to the user
    if (this.configError) {
      throw this.configError;
    }
    return {
      backend: this.modelFor('application'),
      config: this.configModel,
    };
  }

  setupController(controller, resolvedModel) {
    super.setupController(controller, resolvedModel);

    controller.breadcrumbs = [
      {
        label: this.intl.t('engines.kubernetesUi.breadcrumbs.secrets'),
        route: 'secrets',
        linkExternal: true,
      },
      { label: resolvedModel.backend.id },
    ];
  }
}
