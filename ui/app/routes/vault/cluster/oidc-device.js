/**
 * Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';

const AUTH = 'vault.cluster.auth';
const DEVICE = 'vault.cluster.oidc-device';
const NS_DEVICE = 'vault.cluster.oidc-device-ns';

/**
 * Device verification page. Unauthenticated users are sent to the login page
 * first and brought back afterwards.
 */
export default class VaultClusterOidcDeviceRoute extends Route {
  @service auth;
  @service router;

  beforeModel(transition) {
    if (!this.auth.currentTokenName) {
      return this.redirectToAuth({ ...transition.to.params, user_code: transition.to.queryParams.user_code });
    }
  }

  redirectToAuth({ provider_name, namespace = null, user_code = null }, { logout = false } = {}) {
    const { cluster_name } = this.paramsFor('vault.cluster');
    const queryParams = user_code ? { user_code } : {};
    let url = namespace
      ? this.router.urlFor(NS_DEVICE, cluster_name, namespace, provider_name, { queryParams })
      : this.router.urlFor(DEVICE, cluster_name, provider_name, { queryParams });
    url = url.replace(/^(\/?ui)/, '');
    if (logout) {
      this.auth.deleteCurrentToken();
    }
    // Like the authorization endpoint, show the login page for an OIDC provider
    const authQueryParams = { redirect_to: url, o: provider_name };
    if (namespace) {
      authQueryParams.namespace = namespace;
    }
    return this.router.transitionTo(AUTH, cluster_name, { queryParams: authQueryParams });
  }

  model(params) {
    const { provider_name, namespace = null, user_code = null } = params;
    return {
      providerName: provider_name,
      namespace,
      userCode: user_code || '',
    };
  }

  setupController(controller, model) {
    super.setupController(controller, model);
    controller.reauthenticate = () =>
      this.redirectToAuth(
        { provider_name: model.providerName, namespace: model.namespace, user_code: model.userCode },
        { logout: true }
      );
  }
}
