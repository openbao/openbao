/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Route from '@ember/routing/route';
import { inject as service } from '@ember/service';

export default Route.extend({
  flashMessages: service(),
  intl: service(),
  // without an empty model hook here, ember likes to use the parent model, and then things get weird with
  // query params, so here we're no-op'ing the model hook
  model() {},
  afterModel() {
    this.flashMessages.warning(this.intl.t('tools.apiExplorerWarning'), {
      sticky: true,
      preformatted: true,
    });
  },
});
