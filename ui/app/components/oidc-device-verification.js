/**
 * Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

/**
 * @module OidcDeviceVerification
 * OidcDeviceVerification lets an end-user enter the code shown on a device and
 * approve or deny the device's access request.
 *
 * @example
 * ```js
 * <OidcDeviceVerification @providerName="default" @userCode="WDJB-MJHT" @onReauthenticate={{this.reauthenticate}} />
 * ```
 * @param {string} providerName - name of the OIDC provider that issued the user code
 * @param {string} [namespace] - namespace of the OIDC provider
 * @param {string} [userCode] - user code from the verification_uri_complete link, only pre-filled
 * @param {function} onReauthenticate - called when the current token isn't allowed to verify the request
 */

import Component from '@glimmer/component';
import { action } from '@ember/object';
import { inject as service } from '@ember/service';
import { tracked } from '@glimmer/tracking';
import { waitFor } from '@ember/test-waiters';

const ERROR_MESSAGES = {
  invalid_user_code:
    'This code is invalid or has expired. Check the code shown on your device and try again.',
  access_denied: "You aren't allowed to sign in to this application. Contact your administrator for access.",
  invalid_client_id: 'The application that requested access no longer exists.',
  unauthorized_client: "The application that requested access isn't allowed to use this provider.",
  too_many_attempts: 'Too many invalid codes were entered. Wait a few minutes and try again.',
};

export default class OidcDeviceVerificationComponent extends Component {
  @service auth;

  // One of: enter, loading, confirm, approved, denied
  @tracked step = 'enter';
  @tracked userCode = '';
  @tracked request = null;
  @tracked errorMessage = '';
  // The decision being sent: true to approve, false to deny, null if none
  @tracked pendingDecision = null;

  constructor() {
    super(...arguments);
    // Only pre-fill the code, links shouldn't use up verification attempts
    if (this.args.userCode) {
      this.userCode = this.args.userCode;
    }
  }

  get endpoint() {
    return `/v1/identity/oidc/provider/${encodeURIComponent(this.args.providerName)}/authorize`;
  }

  get isPrefilled() {
    return !!this.args.userCode && this.userCode === this.args.userCode;
  }

  get isDeciding() {
    return this.pendingDecision !== null;
  }

  get isLoading() {
    return this.step === 'loading';
  }

  async send(method, data) {
    let url = this.endpoint;
    const options = { namespace: this.args.namespace };
    if (method === 'GET') {
      url += `?${new URLSearchParams(data)}`;
    } else {
      options.data = data;
    }

    try {
      return await this.auth.ajax(url, method, options);
    } catch (errorResponse) {
      let body = {};
      try {
        body = await errorResponse.json();
      } catch {
        // The response has no JSON body
      }
      if (body.errors?.includes('permission denied')) {
        this.args.onReauthenticate?.();
      } else if (body.errors?.includes('namespace not found')) {
        this.errorMessage = 'Unable to find the requested namespace. Please verify the URL and try again.';
      } else {
        this.errorMessage =
          ERROR_MESSAGES[body.error] ||
          body.error_description ||
          body.errors?.join(', ') ||
          'Something went wrong. Please try again.';
      }
      return null;
    }
  }

  @waitFor
  async lookup() {
    this.errorMessage = '';
    this.step = 'loading';
    const response = await this.send('GET', { user_code: this.userCode });
    if (response) {
      this.request = response;
      this.step = 'confirm';
    } else {
      this.step = 'enter';
    }
  }

  @action
  updateUserCode(event) {
    this.userCode = event.target.value;
  }

  @action
  async submitCode(event) {
    event.preventDefault();
    if (!this.userCode.trim()) {
      this.errorMessage = 'Enter the code shown on your device.';
      return;
    }
    await this.lookup();
  }

  @action
  @waitFor
  async decide(approve) {
    if (this.isDeciding) return;
    this.errorMessage = '';
    // Stay on the confirm step with the buttons disabled
    this.pendingDecision = approve;
    let response;
    try {
      response = await this.send('POST', { user_code: this.request.user_code, approve });
    } finally {
      this.pendingDecision = null;
    }
    if (response) {
      this.request = response;
      this.step = approve ? 'approved' : 'denied';
    } else {
      // The request expired or was already decided
      this.request = null;
      this.step = 'enter';
    }
  }

  @action
  startOver() {
    this.request = null;
    this.userCode = '';
    this.errorMessage = '';
    this.step = 'enter';
  }
}
