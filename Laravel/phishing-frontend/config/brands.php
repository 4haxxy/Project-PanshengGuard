<?php

/*
|--------------------------------------------------------------------------
| Brands that phishing emails pretend to be
|--------------------------------------------------------------------------
|
| Used by App\Support\BrandDetector for the admin "Threat intel" page.
|
|   category     group shown on the page
|   keywords     words or phrases that name the brand. Matched case-insensitively
|                as whole words; a space also matches an apostrophe or hyphen,
|                so "touch n go" finds "Touch 'n Go".
|   domains      the brand's real domains. A link to any other host that
|                contains one of host_tokens is reported as a lookalike.
|   host_tokens  how a host name points at the brand: a dot- or hyphen-separated
|                part that starts with the token (tokens of 4 letters or fewer
|                must match the whole part, so "digi" does not match "digital")
|
| Add a brand by adding an entry. Nothing else needs to change.
|
*/

return [
    // Banks
    'Maybank' => ['category' => 'Bank', 'keywords' => ['maybank', 'maybank2u', 'm2u', 'mae app'], 'domains' => ['maybank2u.com.my', 'maybank.com', 'maybank.com.my', 'maybank2u.com'], 'host_tokens' => ['maybank', 'mybank2u']],
    'CIMB' => ['category' => 'Bank', 'keywords' => ['cimb', 'cimb clicks', 'octo app'], 'domains' => ['cimb.com.my', 'cimbclicks.com.my', 'cimb.com'], 'host_tokens' => ['cimb', 'cimbclicks']],
    'Public Bank' => ['category' => 'Bank', 'keywords' => ['public bank', 'pbebank', 'pb engage'], 'domains' => ['pbebank.com', 'publicbank.com.my'], 'host_tokens' => ['pbebank', 'publicbank']],
    'RHB' => ['category' => 'Bank', 'keywords' => ['rhb', 'rhb now'], 'domains' => ['rhbgroup.com', 'rhbnow.com.my', 'rhb.com.my'], 'host_tokens' => ['rhb']],
    'Hong Leong Bank' => ['category' => 'Bank', 'keywords' => ['hong leong', 'hlb connect', 'hlbconnect'], 'domains' => ['hlb.com.my', 'hongleong.com.my'], 'host_tokens' => ['hongleong', 'hlbconnect']],
    'AmBank' => ['category' => 'Bank', 'keywords' => ['ambank', 'amonline'], 'domains' => ['ambank.com.my', 'ambankgroup.com'], 'host_tokens' => ['ambank']],
    'Bank Islam' => ['category' => 'Bank', 'keywords' => ['bank islam', 'bimb'], 'domains' => ['bankislam.com', 'bankislam.biz'], 'host_tokens' => ['bankislam']],
    'Bank Rakyat' => ['category' => 'Bank', 'keywords' => ['bank rakyat', 'irakyat'], 'domains' => ['bankrakyat.com.my', 'irakyat.com.my'], 'host_tokens' => ['bankrakyat', 'irakyat']],
    'BSN' => ['category' => 'Bank', 'keywords' => ['bsn', 'bank simpanan nasional', 'mybsn'], 'domains' => ['mybsn.com.my', 'bsn.com.my'], 'host_tokens' => ['mybsn']],
    'Affin Bank' => ['category' => 'Bank', 'keywords' => ['affin bank', 'affinalways'], 'domains' => ['affinbank.com.my', 'affinalways.com'], 'host_tokens' => ['affin']],
    'Alliance Bank' => ['category' => 'Bank', 'keywords' => ['alliance bank', 'allianceonline'], 'domains' => ['alliancebank.com.my', 'allianceonline.com.my'], 'host_tokens' => ['alliancebank', 'allianceonline']],
    'OCBC' => ['category' => 'Bank', 'keywords' => ['ocbc'], 'domains' => ['ocbc.com.my', 'ocbc.com'], 'host_tokens' => ['ocbc']],
    'UOB' => ['category' => 'Bank', 'keywords' => ['uob'], 'domains' => ['uob.com.my', 'uob.com'], 'host_tokens' => ['uob']],
    'HSBC' => ['category' => 'Bank', 'keywords' => ['hsbc'], 'domains' => ['hsbc.com.my', 'hsbc.com'], 'host_tokens' => ['hsbc']],
    'Bank Negara Malaysia' => ['category' => 'Government', 'keywords' => ['bank negara', 'bnm'], 'domains' => ['bnm.gov.my'], 'host_tokens' => ['banknegara', 'bnm']],

    // E-wallets and payments
    "Touch 'n Go eWallet" => ['category' => 'E-wallet & payments', 'keywords' => ['touch n go', 'touchngo', 'tng ewallet', 'tng digital', 'tngo'], 'domains' => ['touchngo.com.my', 'tngdigital.com.my'], 'host_tokens' => ['touchngo', 'tngdigital', 'tng']],
    'Boost' => ['category' => 'E-wallet & payments', 'keywords' => ['boost ewallet', 'boost e-wallet', 'myboost', 'boost app'], 'domains' => ['myboost.com.my', 'boost-my.com'], 'host_tokens' => ['myboost']],
    'GrabPay' => ['category' => 'E-wallet & payments', 'keywords' => ['grabpay', 'grab app', 'grabfood', 'grabcar', 'grab rewards'], 'domains' => ['grab.com'], 'host_tokens' => ['grabpay']],
    'ShopeePay' => ['category' => 'E-wallet & payments', 'keywords' => ['shopeepay'], 'domains' => ['shopee.com.my'], 'host_tokens' => ['shopeepay']],
    'DuitNow' => ['category' => 'E-wallet & payments', 'keywords' => ['duitnow'], 'domains' => ['duitnow.my', 'paynet.my'], 'host_tokens' => ['duitnow']],
    'PayPal' => ['category' => 'E-wallet & payments', 'keywords' => ['paypal'], 'domains' => ['paypal.com', 'paypal.me'], 'host_tokens' => ['paypal']],

    // Couriers
    'Pos Malaysia' => ['category' => 'Courier', 'keywords' => ['pos laju', 'poslaju', 'pos malaysia'], 'domains' => ['pos.com.my'], 'host_tokens' => ['poslaju', 'posmalaysia']],
    'J&T Express' => ['category' => 'Courier', 'keywords' => ['j&t express', 'j&t', 'jnt express'], 'domains' => ['jtexpress.my'], 'host_tokens' => ['jtexpress', 'jnt']],
    'DHL' => ['category' => 'Courier', 'keywords' => ['dhl'], 'domains' => ['dhl.com', 'dhl.com.my'], 'host_tokens' => ['dhl']],
    'FedEx' => ['category' => 'Courier', 'keywords' => ['fedex'], 'domains' => ['fedex.com'], 'host_tokens' => ['fedex']],
    'Ninja Van' => ['category' => 'Courier', 'keywords' => ['ninja van', 'ninjavan'], 'domains' => ['ninjavan.co'], 'host_tokens' => ['ninjavan']],
    'GDEX' => ['category' => 'Courier', 'keywords' => ['gdex'], 'domains' => ['gdexpress.com'], 'host_tokens' => ['gdex']],
    'SPX Express' => ['category' => 'Courier', 'keywords' => ['spx express', 'shopee express'], 'domains' => ['spx.com.my'], 'host_tokens' => ['spx']],

    // Government
    'LHDN (HASiL)' => ['category' => 'Government', 'keywords' => ['lhdn', 'lembaga hasil', 'mytax', 'inland revenue'], 'domains' => ['hasil.gov.my'], 'host_tokens' => ['lhdn', 'hasil', 'mytax']],
    'KWSP (EPF)' => ['category' => 'Government', 'keywords' => ['kwsp', 'epf', 'i-akaun', 'employees provident fund'], 'domains' => ['kwsp.gov.my'], 'host_tokens' => ['kwsp', 'epf']],
    'PERKESO (SOCSO)' => ['category' => 'Government', 'keywords' => ['perkeso', 'socso'], 'domains' => ['perkeso.gov.my'], 'host_tokens' => ['perkeso', 'socso']],
    'JPJ' => ['category' => 'Government', 'keywords' => ['jpj', 'jabatan pengangkutan jalan', 'mysikap', 'saman jpj'], 'domains' => ['jpj.gov.my'], 'host_tokens' => ['jpj']],
    'PDRM' => ['category' => 'Government', 'keywords' => ['pdrm', 'polis diraja malaysia', 'saman polis'], 'domains' => ['rmp.gov.my'], 'host_tokens' => ['pdrm']],
    'MySejahtera' => ['category' => 'Government', 'keywords' => ['mysejahtera'], 'domains' => ['mysejahtera.malaysia.gov.my'], 'host_tokens' => ['mysejahtera']],
    'Government aid (STR / BSH)' => ['category' => 'Government', 'keywords' => ['sumbangan tunai rahmah', 'bantuan sara hidup', 'sumbangan asas rahmah'], 'domains' => ['bantuantunai.hasil.gov.my'], 'host_tokens' => ['bantuan', 'rahmah']],
    'MyEG' => ['category' => 'Government', 'keywords' => ['myeg'], 'domains' => ['myeg.com.my'], 'host_tokens' => ['myeg']],

    // Telco and utilities
    'TNB' => ['category' => 'Telco & utilities', 'keywords' => ['tnb', 'tenaga nasional', 'mytnb'], 'domains' => ['tnb.com.my', 'mytnb.com.my'], 'host_tokens' => ['tnb']],
    'Unifi (TM)' => ['category' => 'Telco & utilities', 'keywords' => ['unifi', 'telekom malaysia'], 'domains' => ['unifi.com.my', 'tm.com.my'], 'host_tokens' => ['unifi']],
    'Maxis' => ['category' => 'Telco & utilities', 'keywords' => ['maxis', 'hotlink'], 'domains' => ['maxis.com.my', 'hotlink.com.my'], 'host_tokens' => ['maxis', 'hotlink']],
    'CelcomDigi' => ['category' => 'Telco & utilities', 'keywords' => ['celcomdigi', 'celcom', 'digi'], 'domains' => ['celcomdigi.com', 'celcom.com.my', 'digi.com.my'], 'host_tokens' => ['celcom', 'digi']],
    'Air Selangor' => ['category' => 'Telco & utilities', 'keywords' => ['air selangor', 'syabas'], 'domains' => ['airselangor.com'], 'host_tokens' => ['airselangor']],

    // Online services
    'Google' => ['category' => 'Online services', 'keywords' => ['google', 'gmail'], 'domains' => ['google.com', 'google.com.my', 'gmail.com', 'youtube.com', 'goo.gl'], 'host_tokens' => ['google', 'gmail']],
    'Microsoft' => ['category' => 'Online services', 'keywords' => ['microsoft', 'office 365', 'microsoft 365', 'outlook account', 'onedrive', 'sharepoint'], 'domains' => ['microsoft.com', 'live.com', 'office.com', 'outlook.com', 'sharepoint.com', 'microsoftonline.com'], 'host_tokens' => ['microsoft', 'office365', 'outlook', 'onedrive', 'sharepoint']],
    'Apple' => ['category' => 'Online services', 'keywords' => ['apple id', 'icloud', 'apple account', 'apple support', 'app store'], 'domains' => ['apple.com', 'icloud.com'], 'host_tokens' => ['apple', 'icloud']],
    'Meta (Facebook, Instagram, WhatsApp)' => ['category' => 'Online services', 'keywords' => ['facebook', 'instagram', 'whatsapp', 'meta business'], 'domains' => ['facebook.com', 'instagram.com', 'whatsapp.com', 'meta.com', 'fb.com'], 'host_tokens' => ['facebook', 'instagram', 'whatsapp']],
    'Netflix' => ['category' => 'Online services', 'keywords' => ['netflix'], 'domains' => ['netflix.com'], 'host_tokens' => ['netflix']],
    'OpenAI (ChatGPT)' => ['category' => 'Online services', 'keywords' => ['chatgpt', 'openai'], 'domains' => ['openai.com', 'chatgpt.com'], 'host_tokens' => ['openai', 'chatgpt']],

    // Shopping and travel
    'Shopee' => ['category' => 'Shopping & travel', 'keywords' => ['shopee'], 'domains' => ['shopee.com.my', 'shopee.com'], 'host_tokens' => ['shopee']],
    'Lazada' => ['category' => 'Shopping & travel', 'keywords' => ['lazada'], 'domains' => ['lazada.com.my', 'lazada.com'], 'host_tokens' => ['lazada']],
    'AirAsia' => ['category' => 'Shopping & travel', 'keywords' => ['airasia', 'air asia'], 'domains' => ['airasia.com'], 'host_tokens' => ['airasia']],
    'Malaysia Airlines' => ['category' => 'Shopping & travel', 'keywords' => ['malaysia airlines', 'enrich points'], 'domains' => ['malaysiaairlines.com'], 'host_tokens' => ['malaysiaairlines']],
];
