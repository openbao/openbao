/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';
import { inject as service } from '@ember/service';
import { expandAttributeMeta } from 'vault/utils/field-to-attrs';
import { translateModelFields } from 'vault/utils/translate-model-fields';
import { computed } from '@ember/object';

//leader_api_addr (string: <required>) – Address of the leader node in the Raft cluster to which this node is trying to join.

//retry (bool: false) - Retry joining the Raft cluster in case of failures.

//leader_ca_cert (string: "") - CA certificate used to communicate with Raft's leader node.

//leader_client_cert (string: "") - Client certificate used to communicate with Raft's leader node.

//leader_client_key (string: "") - Client key used to communicate with Raft's leader node.

export default Model.extend({
  intl: service(),
  leaderApiAddr: attr('string', {
    labelKey: 'settings.raftJoin.leaderApiAddress',
  }),
  retry: attr('boolean', {
    labelKey: 'settings.raftJoin.retry',
  }),
  leaderCaCert: attr('string', {
    labelKey: 'settings.raftJoin.leaderCaCertificate',
    editType: 'file',
  }),
  leaderClientCert: attr('string', {
    labelKey: 'settings.raftJoin.leaderClientCertificate',
    editType: 'file',
  }),
  leaderClientKey: attr('string', {
    labelKey: 'settings.raftJoin.leaderClientKey',
    editType: 'file',
  }),
  fields: computed(function () {
    return translateModelFields(
      expandAttributeMeta(this, [
        'leaderApiAddr',
        'leaderCaCert',
        'leaderClientCert',
        'leaderClientKey',
        'retry',
      ]),
      this.intl
    );
  }),
});
