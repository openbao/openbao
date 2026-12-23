/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Model, { attr } from '@ember-data/model';

export default class MountConfigModel extends Model {
  @attr({
    labelKey: 'access.mount.config.defaultLeaseTtl',
    editType: 'ttl',
  })
  defaultLeaseTtl;

  @attr({
    labelKey: 'access.mount.config.maxLeaseTtl',
    editType: 'ttl',
  })
  maxLeaseTtl;

  @attr({
    labelKey: 'access.mount.config.auditRequestKeys',
    editType: 'stringArray',
    helpTextKey: 'access.mount.config.auditRequestKeysHelp',
  })
  auditNonHmacRequestKeys;

  @attr({
    labelKey: 'access.mount.config.auditResponseKeys',
    editType: 'stringArray',
    helpTextKey: 'access.mount.config.auditResponseKeysHelp',
  })
  auditNonHmacResponseKeys;

  @attr('string', {
    editType: 'boolean',
    labelKey: 'access.mount.config.listingVisibility',
    trueValue: 'unauth',
    falseValue: 'hidden',
  })
  listingVisibility;

  @attr({
    labelKey: 'access.mount.config.passthroughHeaders',
    helpTextKey: 'access.mount.config.passthroughHeadersHelp',
    editType: 'stringArray',
  })
  passthroughRequestHeaders;

  @attr({
    labelKey: 'access.mount.config.responseHeaders',
    helpTextKey: 'access.mount.config.responseHeadersHelp',
    editType: 'stringArray',
  })
  allowedResponseHeaders;

  @attr('string', {
    labelKey: 'access.mount.config.tokenType',
    helpTextKey: 'access.mount.config.tokenTypeHelp',
    possibleValues: ['default-service', 'default-batch', 'batch', 'service'],
    noDefault: true,
  })
  tokenType;
}
