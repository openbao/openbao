/**
 * Copyright (c) HashiCorp, Inc.
 * SPDX-License-Identifier: MPL-2.0
 */

import Component from '@ember/component';
import { computed } from '@ember/object';
import { inject as service } from '@ember/service';
import parseURL from 'core/utils/parse-url';
import config from 'open-api-explorer/config/environment';

const { APP } = config;

const SearchFilterPlugin = () => {
  return {
    fn: {
      opsFilter: (taggedOps, phrase) => {
        // filter each tag's operations by path, then drop tags with no remaining operations.
        return taggedOps
          .map((tagVal) =>
            tagVal.set(
              'operations',
              tagVal.get('operations').filter((op) => op.get('path').includes(phrase))
            )
          )
          .filter((tagVal) => tagVal.get('operations').size > 0);
      },
    },
  };
};

const CONFIG = (SwaggerUIBundle, componentInstance, initialFilter) => {
  return {
    dom_id: `#${componentInstance.elementId}-swagger`,
    url: '/v1/sys/internal/specs/openapi',
    deepLinking: false,
    presets: [SwaggerUIBundle.presets.apis],
    plugins: [SwaggerUIBundle.plugins.DownloadUrl, SearchFilterPlugin],
    // 'list' expands tags, but not operations
    docExpansion: 'list',
    operationsSorter: 'alpha',
    filter: initialFilter || true,
    // this makes sure we show the x-vault- options
    showExtensions: true,
    // we don't have any models defined currently
    defaultModelsExpandDepth: -1,
    defaultModelExpandDepth: 1,
    requestInterceptor: (req) => {
      // we need to add vault authorization header
      // and namepace headers for things to work properly
      req.headers['X-Vault-Token'] = componentInstance.auth.currentToken;

      const namespace = componentInstance.namespaceService.path;
      if (namespace && !APP.NAMESPACE_ROOT_URLS.some((str) => req.url.includes(str))) {
        req.headers['X-Vault-Namespace'] = namespace;
      }
      // we want to link to the right JSON in swagger UI so
      // it's already been pre-pended
      if (!req.loadSpec) {
        const { protocol, host, pathname, search } = parseURL(req.url);
        //paths in the spec don't have /v1 in them, so we need to add that here
        //           http(s):  vlt.io:4200  /sys/mounts
        req.url = `${protocol}//${host}/v1${pathname}${search}`;
      }
      return req;
    },
    onComplete: () => {
      componentInstance.set('swaggerLoading', false);
    },
  };
};

export default Component.extend({
  auth: service(),
  intl: service(),
  language: service(),
  namespaceService: service('namespace'),
  initialFilter: null,
  onFilterChange() {},
  swaggerLoading: true,

  apiExplorerTitle: computed('language.locale', function () {
    return this.intl.t('tools.apiExplorerTitle');
  }),

  apiPathsPrefix: computed('language.locale', function () {
    return this.intl.t('tools.apiPathsPrefix');
  }),

  filterOperationsAria: computed('language.locale', function () {
    return this.intl.t('tools.filterOperationsAria');
  }),

  filterOperationsPlaceholder: computed('language.locale', function () {
    return this.intl.t('tools.filterOperationsPlaceholder');
  }),

  apiNamespaceHeader: computed('language.locale', function () {
    return this.intl.t('tools.apiNamespaceHeader');
  }),

  apiNamespaceUse: computed('language.locale', function () {
    return this.intl.t('tools.apiNamespaceUse');
  }),

  apiNamespacePrefix: computed('language.locale', function () {
    return this.intl.t('tools.apiNamespacePrefix');
  }),

  apiNamespaceDocs: computed('language.locale', function () {
    return this.intl.t('tools.apiNamespaceDocs');
  }),

  async didInsertElement() {
    const { default: SwaggerUIBundle } = await import('swagger-ui-dist/swagger-ui-bundle.js');
    this._super(...arguments);
    // trim any initial slashes
    const initialFilter = this.initialFilter.replace(/^(\/)+/, '');
    SwaggerUIBundle(CONFIG(SwaggerUIBundle, this, initialFilter));
  },

  actions: {
    // sets the filter so the query param is updated so we get sharable URLs
    updateFilter(e) {
      this.onFilterChange(e.target.value || '');
    },
    proxyEvent(e) {
      const swaggerInput = this.element.querySelector('.operation-filter-input');

      // Set up a custom event which points to our correct target. Usually
      // dispatchEvent(...) would handle setting the target on our event,
      // but we're bypassing this and calling the React onChange prop.
      //
      // When upgrading swagger-ui-dist, it may pull in a new React version
      // which may break this.
      const evt = new CustomEvent('input', { bubbles: true });
      Object.defineProperty(evt, 'target', { writable: false, value: swaggerInput });
      Object.defineProperty(evt, 'currentTarget', { writable: false, value: swaggerInput });
      evt.simulated = true;
      swaggerInput.value = e.target.value.replace(/^(\/)+/, '');

      const rHandle = Object.keys(swaggerInput).find((k) => k.startsWith('__reactProps'));
      swaggerInput[rHandle].onChange(evt);
    },
  },
});
