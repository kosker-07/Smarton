import { initialLanguage, selectLanguage } from './language.mjs';

const messages = {
  en: {
    language: 'Language',
    skip: 'Skip to profile',
    title: 'Customer profile',
    subtitle: 'Synthetic tenant profile · No live data · No credentials stored',
    authenticated: 'Authenticated · Synthetic session',
    brand: 'Brand & assets',
    brandName: 'Brand name',
    brandNameValue: 'Demo Brand',
    brandTier: 'Tier',
    brandTierValue: 'Standard',
    brandAssets: 'Assets',
    brandAssetsValue: '3 synthetic assets',
    product: 'Product',
    productName: 'Product',
    productNameValue: 'Campaign Manager',
    productPlan: 'Plan',
    productPlanValue: 'Starter',
    productStatus: 'Status',
    productStatusValue: 'Active',
    subscription: 'Subscription',
    subscriptionLevel: 'Level',
    subscriptionLevelValue: 'Monthly',
    subscriptionRenewal: 'Renewal',
    subscriptionRenewalValue: '2030-02-01',
    subscriptionPayment: 'Payment',
    subscriptionPaymentValue: 'Simulated · €0.00',
    objectives: 'Objectives',
    objectivesList: ['Acquire new users', 'Improve advertising', 'Grow revenue'],
    connector: 'Connector state',
    connectorState: 'State',
    connectorStateValue: 'Connected · Simulated',
    connectorChannel: 'Channel',
    connectorChannelValue: 'GA4 · Viewer grant reported, not API-verified',
    connectorSync: 'Last sync',
    connectorSyncValue: 'Unknown',
  },
  tr: {
    language: 'Dil',
    skip: 'Profila geç',
    title: 'Müşteri profili',
    subtitle: 'Sentetik kiracı profili · Canlı veri yok · Kimlik bilgisi saklanmadı',
    authenticated: 'Kimlik doğrulandı · Sentetik oturum',
    brand: 'Marka & varlıklar',
    brandName: 'Marka adı',
    brandNameValue: 'Demo Marka',
    brandTier: 'Katman',
    brandTierValue: 'Standart',
    brandAssets: 'Varlıklar',
    brandAssetsValue: '3 sentetik varlık',
    product: 'Ürün',
    productName: 'Ürün',
    productNameValue: 'Kampanya Yöneticisi',
    productPlan: 'Plan',
    productPlanValue: 'Başlangıç',
    productStatus: 'Durum',
    productStatusValue: 'Etkin',
    subscription: 'Abonelik',
    subscriptionLevel: 'Seviye',
    subscriptionLevelValue: 'Aylık',
    subscriptionRenewal: 'Yenileme',
    subscriptionRenewalValue: '2030-02-01',
    subscriptionPayment: 'Ödeme',
    subscriptionPaymentValue: 'Simülasyon · €0,00',
    objectives: 'Hedefler',
    objectivesList: ['Yeni kullanıcılar edinmek', 'Reklamları iyileştirmek', 'Geliri artırmak'],
    connector: 'Bağlayıcı durumu',
    connectorState: 'Durum',
    connectorStateValue: 'Bağlandı · Simülasyon',
    connectorChannel: 'Kanal',
    connectorChannelValue: 'GA4 · Görüntüleme izni bildirildi, API ile doğrulanmadı',
    connectorSync: 'Son eşitleme',
    connectorSyncValue: 'Bilinmiyor',
  },
};

const buttons = document.querySelectorAll('#language button');
const auth = document.querySelector('#auth-status');
const title = document.querySelector('#profile-title');
const subtitle = document.querySelector('#profile-subtitle');
const fields = {
  brand: { heading: 'brand-heading', name: 'brand-name-heading', nameValue: 'brand-name', tier: 'brand-tier-heading', tierValue: 'brand-tier', assets: 'brand-assets-heading', assetsValue: 'brand-assets' },
  product: { heading: 'product-heading', name: 'product-name-heading', nameValue: 'product-name', plan: 'product-plan-heading', planValue: 'product-plan', status: 'product-status-heading', statusValue: 'product-status' },
  subscription: { heading: 'subscription-heading', level: 'subscription-level-heading', levelValue: 'subscription-level', renewal: 'subscription-renewal-heading', renewalValue: 'subscription-renewal', payment: 'subscription-payment-heading', paymentValue: 'subscription-payment' },
  objectives: { heading: 'objectives-heading' },
  connector: { heading: 'connector-heading', state: 'connector-state-heading', stateValue: 'connector-state', channel: 'connector-channel-heading', channelValue: 'connector-channel', sync: 'connector-sync-heading', syncValue: 'connector-sync' },
};

let language = initialLanguage(window);

function copy(key) {
  return messages[language]?.[key] ?? '';
}

function render(lang) {
  language = lang;
  document.documentElement.lang = lang;
  document.title = `SMARTon | ${copy('title')}`;
  document.querySelector('.skip').textContent = copy('skip');
  document.querySelector('#language').setAttribute('aria-label', copy('language') ?? 'Language');
  auth.textContent = copy('authenticated');
  title.textContent = copy('title');
  subtitle.textContent = copy('subtitle');

  const brandM = copy('brand');
  const productM = copy('product');
  const subscriptionM = copy('subscription');
  const objectivesM = copy('objectives');
  const connectorM = copy('connector');

  document.querySelector('#brand-heading').textContent = brandM;
  document.querySelector('#brand-name-heading').textContent = copy('brandName');
  document.querySelector('#brand-name').textContent = copy('brandNameValue');
  document.querySelector('#brand-tier-heading').textContent = copy('brandTier');
  document.querySelector('#brand-tier').textContent = copy('brandTierValue');
  document.querySelector('#brand-assets-heading').textContent = copy('brandAssets');
  document.querySelector('#brand-assets').textContent = copy('brandAssetsValue');

  document.querySelector('#product-heading').textContent = productM;
  document.querySelector('#product-name-heading').textContent = copy('productName');
  document.querySelector('#product-name').textContent = copy('productNameValue');
  document.querySelector('#product-plan-heading').textContent = copy('productPlan');
  document.querySelector('#product-plan').textContent = copy('productPlanValue');
  document.querySelector('#product-status-heading').textContent = copy('productStatus');
  document.querySelector('#product-status').textContent = copy('productStatusValue');

  document.querySelector('#subscription-heading').textContent = subscriptionM;
  document.querySelector('#subscription-level-heading').textContent = copy('subscriptionLevel');
  document.querySelector('#subscription-level').textContent = copy('subscriptionLevelValue');
  document.querySelector('#subscription-renewal-heading').textContent = copy('subscriptionRenewal');
  document.querySelector('#subscription-renewal').textContent = copy('subscriptionRenewalValue');
  document.querySelector('#subscription-payment-heading').textContent = copy('subscriptionPayment');
  document.querySelector('#subscription-payment').textContent = copy('subscriptionPaymentValue');

  document.querySelector('#objectives-heading').textContent = objectivesM;
  const list = document.querySelector('#objectives-list');
  list.replaceChildren();
  for (const item of copy('objectivesList')) {
    const li = document.createElement('li');
    li.textContent = item;
    list.append(li);
  }

  document.querySelector('#connector-heading').textContent = connectorM;
  document.querySelector('#connector-state-heading').textContent = copy('connectorState');
  document.querySelector('#connector-state').textContent = copy('connectorStateValue');
  document.querySelector('#connector-channel-heading').textContent = copy('connectorChannel');
  document.querySelector('#connector-channel').textContent = copy('connectorChannelValue');
  document.querySelector('#connector-sync-heading').textContent = copy('connectorSync');
  document.querySelector('#connector-sync').textContent = copy('connectorSyncValue');

  for (const button of buttons) {
    button.setAttribute('aria-pressed', String(button.dataset.lang === lang));
  }
}

for (const button of buttons) {
  button.addEventListener('click', () => selectLanguage(window, button.dataset.lang, render));
}

render(language);
