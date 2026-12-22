/**
 * Copyright (c) 2026 OpenBao a Series of LF Projects, LLC
 * SPDX-License-Identifier: MPL-2.0
 */

import Controller from '@ember/controller';

export default class VaultClusterOidcDeviceController extends Controller {
  queryParams = ['user_code'];
  user_code = null;
}
