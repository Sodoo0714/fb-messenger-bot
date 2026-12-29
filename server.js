require('dotenv').config();
const crypto = require('crypto');
const express = require('express');
const axios = require('axios');

const app = express();
app.use((req, res, next) => {
  if (!(req.method === 'GET' && req.url === '/')) {
    // req.path: query string-д VERIFY_TOKEN ирдэг тул логт бичихгүй
    console.log(`INCOMING REQUEST: ${req.method} ${req.path}`);
  }
  next();
});
// rawBody нь webhook-ийн гарын үсэг шалгахад хэрэгтэй (доорх verifySignature)
app.use(
  express.json({
    verify: (req, res, buf) => {
      req.rawBody = buf;
    },
  })
);

const VERIFY_TOKEN = process.env.VERIFY_TOKEN;
const PAGE_ACCESS_TOKEN = process.env.PAGE_ACCESS_TOKEN;
const ANTHROPIC_API_KEY = process.env.ANTHROPIC_API_KEY; // Шинэ: Claude AI түлхүүр
const APP_SECRET = process.env.APP_SECRET; // Meta App > Settings > Basic > App Secret
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD; // удирдлагын хаягуудын нууц үг
const GRAPH_API_VERSION = 'v25.0';

// ---------------------------------------------------------------------------
// ХАМГААЛАЛТ
// ---------------------------------------------------------------------------
function safeEqual(a, b) {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  return bufA.length === bufB.length && crypto.timingSafeEqual(bufA, bufB);
}

// Webhook хүсэлт үнэхээр Facebook-ээс ирсэн эсэхийг X-Hub-Signature-256-аар шалгана.
// APP_SECRET тохируулаагүй бол шалгалтгүй өнгөрөөнө (бот зогсохгүйн тулд) —
// эхлэх үед логт анхааруулга гарна.
function verifySignature(req, res, next) {
  if (!APP_SECRET) return next();
  const expected =
    'sha256=' +
    crypto.createHmac('sha256', APP_SECRET).update(req.rawBody || '').digest('hex');
  if (safeEqual(req.get('x-hub-signature-256') || '', expected)) return next();
  console.error('Webhook татгалзсан: гарын үсэг буруу (APP_SECRET зөв эсэхийг шалгана уу)');
  return res.sendStatus(403);
}

// Удирдлагын хаягууд (/setup-profile г.м.). Браузер нэвтрэх цонх гаргана:
// нэр нь юу ч байж болно, нууц үг нь ADMIN_PASSWORD.
// ADMIN_PASSWORD тохируулаагүй бол эдгээр хаяг хаалттай.
function requireAdmin(req, res, next) {
  if (!ADMIN_PASSWORD) {
    return res.status(403).send('ADMIN_PASSWORD тохируулаагүй тул энэ хаяг хаалттай.');
  }
  const [scheme, encoded] = (req.get('authorization') || '').split(' ');
  if (scheme.toLowerCase() === 'basic' && encoded) {
    const decoded = Buffer.from(encoded, 'base64').toString('utf8');
    const password = decoded.slice(decoded.indexOf(':') + 1);
    if (safeEqual(password, ADMIN_PASSWORD)) return next();
  }
  res.set('WWW-Authenticate', 'Basic realm="Bot admin", charset="UTF-8"');
  return res.sendStatus(401);
}

// ---------------------------------------------------------------------------
// ЭМНЭЛГИЙН МЭДЭЭЛЭЛ
// ---------------------------------------------------------------------------
const INFO = {
  phone: '7035-0888, 9935-2335',
  hours: 'Долоо хоногийн 7 өдөр, 24 цагаар',
  address:
    'Эрдэнэт хот, 11-р хороолол,\nхойд дугуй дэлгүүрийн баруун хойшоо\nшороон замаар өгсөх замд',
  website: 'https://badarhundaga.mn',
  services:
    'Манай эмнэлгийн үйлчилгээнүүд:\n' +
    '\n🏥 Хэвтэн эмчилгээ\n' +
    '• Дотрын эмчилгээ\n' +
    '• Уламжлалт эмчилгээ\n' +
    '\n☀️ Өдрийн эмчилгээ\n' +
    '• Эмийн эмчилгээ\n' +
    '• Бариа засал:\n' +
    '   – Суваг хөөх бариа\n' +
    '   – Цэгэн бариа\n' +
    '   – Бүх биеийн бариа\n' +
    '\n🩺 Амбулаторийн үзлэг\n' +
    '• Дотрын эмчийн үзлэг\n' +
    '• Уламжлалт эмчилгээний үзлэг\n' +
    '\n🔬 Лабораторийн шинжилгээ\n' +
    '• Цусны дэлгэрэнгүй шинжилгээ\n' +
    '• Биохимийн шинжилгээ\n' +
    '• Шээсний ерөнхий шинжилгээ\n' +
    '• В, С вирусын шинжилгээ\n' +
    '• Цусан дахь сахарын шинжилгээ\n' +
    '\n🔎 Дээрх бүх шинжилгээг манай эмнэлэг дотроо авдаг тул өөр газар явах шаардлагагүй.\n' +
    '\n💡 Хэвтэн эмчлүүлэх тохиолдолд эдгээр бүх үйлчилгээ ор хоногийн төлбөрт багтсан байдаг.',
  rooms:
    'Хэвтэн эмчилгээний өрөөний үнэ (1 хоног):\n' +
    '\n🛏 4 ортой өрөө — 100,000₮\n' +
    '🛏 3 ортой өрөө — 110,000₮\n' +
    '🛏 2 ортой өрөө — 120,000₮\n' +
    '🛏 1 ортой өрөө — 150,000₮\n' +
    '\n✅ Ор хоногийн төлбөрт манай эмнэлгийн бүх үйлчилгээ (эмчийн үзлэг, эмийн эмчилгээ, ' +
    'уламжлалт эмчилгээ, бариа засал, лабораторийн шинжилгээ) бүрэн багтсан болно. ' +
    'Нэмэлт төлбөр төлөх шаардлагагүй.\n' +
    '\nМөн эмчилгээний төлбөрөө ArdPay-ээр хүү, шимтгэлгүйгээр хуваан төлөх боломжтой. 💳\n' +
    '\nДэлгэрэнгүй мэдээлэл, өрөө захиалгын талаар лавлах утсаар холбогдоно уу.',
  insurance:
    'Манай эмнэлэг одоогоор эрүүл мэндийн даатгалаар хэвтүүлэн эмчилдэггүй.\n' +
    '\nЭнэ нь эрүүл мэндийн даатгалын зүгээс хувийн эмнэлгүүдтэй хэвтэн эмчилгээний ' +
    'гэрээ байгуулаагүйтэй холбоотой юм. Тиймээс хэвтэн эмчилгээний төлбөрийг ' +
    'өөрөө хариуцах болно.\n' +
    '\nДэлгэрэнгүй мэдээллийг лавлах утаснаас авна уу.',
  ardpay:
    'Эмчилгээний төлбөрөө ArdPay-ээр хүү, шимтгэлгүйгээр хуваан төлөх боломжтой боллоо! 🎉\n' +
    '\n✅ 0% хүү, шимтгэл байхгүй\n' +
    '✅ 1% ardcoin урамшуулал\n' +
    '✅ Ard аппликейшнээр шуурхай төлөлт\n' +
    '\nДэлгэрэнгүй мэдээллийг лавлах утаснаас (7035-0888, 9935-2335) авна уу.',
};

const LOCATION_IMAGE_URL = 'https://badarhundaga.mn/bairshil.jpg?v=2';
const PAGE_ID = '221185958767806'; // Бадархундага Рашаан эмнэлгийн Page ID — өөрийн коммент давталтаас сэргийлнэ
const PAGE_URL = `https://www.facebook.com/${PAGE_ID}`; // Follow товчны холбоос

// "Ажилтантай холбогдох" дарсны дараа илгээх дагалдах мессежийн тохиргоо.
// Ажилтны нэрийг солихдоо зөвхөн энэ мөрийг засна.
const STAFF_NAME = 'Хулан';
const STAFF_FOLLOWUP_DELAY_MS = 2 * 60 * 1000; // 2 минут

// Ярилцлага "дуусаад" тодорхой хугацаа өнгөрсний дараа сануулга илгээх тохиргоо
// (жишээ нь: chat bot-той ярилцаад асуулт зогссоны дараа дахин сануулах).
// Хэрэглэгч ямар нэг мессеж/товч илгээх бүрд энэ хугацаа ШИНЭЭР эхэлнэ — өөрөөр
// хэлбэл идэвхтэй ярилцаж байх хугацаанд огт ирэхгүй, зөвхөн чимээгүй болсны
// дараа л явна.
const REENGAGE_DELAY_MS = 60 * 60 * 1000; // 1 цаг
const REENGAGE_MESSAGE =
  'Сайн байна уу! 😊 Танд манай эмнэлэгтэй холбоотой өөр асуух зүйл, эсвэл ' +
  'нэмэлт мэдээлэл хэрэгтэй байвал бид энд байна.\n\n' +
  'Хэрэв та манай Page-ийг дагаагүй бол доорх товчоор дагаад, шинэ мэдээллийг ' +
  'цаг алдалгүй аваарай!';

// senderId -> хүлээгдэж буй setTimeout handle. Нэг Node процессийн санах ойд
// хадгалагдана (database шаардахгүй), гэхдээ Render дахин deploy/restart
// хийхэд бүх хүлээгдэж буй сануулга алга болно.
const reengageTimers = new Map();

function scheduleReengage(senderId) {
  const existing = reengageTimers.get(senderId);
  if (existing) clearTimeout(existing);

  const timer = setTimeout(() => {
    reengageTimers.delete(senderId);
    sendReengageMessage(senderId);
  }, REENGAGE_DELAY_MS);

  reengageTimers.set(senderId, timer);
}

// Ерөнхий сануулгыг илгээхгүй байхаар цуцлах туслах функц.
// "Ажилтантай холбогдох" дарсан үед дуудагдана.
function cancelReengage(senderId) {
  const existing = reengageTimers.get(senderId);
  if (existing) {
    clearTimeout(existing);
    reengageTimers.delete(senderId);
  }
}

// ---------------------------------------------------------------------------
// АЖИЛТАН ӨӨРӨӨ БИЧИХЭД БОТЫГ ТҮР ЗОГСООХ
// Ажилтан Page-ийн inbox-оос (Meta Business Suite г.м.) хэрэглэгчид бичихэд
// Facebook "echo" event илгээдэг. Ботын өөрийн мессежээс ялгаж, хүн бичсэн бол
// зөвхөн тэр хэрэглэгч дээр ботыг 12 цаг зогсооно. Ажилтан дахин бичих бүрд
// 12 цаг шинээр эхэлнэ. Чатад "#бот" гэж бичвэл хугацаанаас өмнө буцааж асна.
// Санах ойд хадгалагдах тул Render restart/deploy хийхэд бүх зогсолт арилна.
// ШААРДЛАГА: Meta App-ын Webhooks тохиргоонд "message_echoes" асаалттай байх.
// ---------------------------------------------------------------------------
const HUMAN_PAUSE_MS = 12 * 60 * 60 * 1000; // 12 цаг
const BOT_RESUME_COMMAND = '#бот';
const BOT_MESSAGE_METADATA = 'sent-by-bot'; // ботын илгээсэн мессеж бүрт хавсаргана
let botAppId = null; // эхлэхэд /app-аас авна — ботын echo-г app_id-аар нь танина

const humanPausedUntil = new Map(); // senderId -> зогсолт дуусах цаг (ms)

function isBotPaused(senderId) {
  const until = humanPausedUntil.get(senderId);
  if (!until) return false;
  if (Date.now() < until) return true;
  humanPausedUntil.delete(senderId);
  return false;
}

function pauseBotForUser(senderId) {
  humanPausedUntil.set(senderId, Date.now() + HUMAN_PAUSE_MS);
  cancelReengage(senderId);
}

function handleEcho(event) {
  const message = event.message;
  const userId = event.recipient && event.recipient.id;
  if (!userId) return;

  // Ботын өөрийн мессеж (Send API-аар metadata-тай, эсвэл манай App-аас) — алгасна
  if (message.metadata === BOT_MESSAGE_METADATA) return;
  if (botAppId && String(message.app_id) === botAppId) return;

  const text = (message.text || '').trim().toLowerCase();
  if (text === BOT_RESUME_COMMAND) {
    humanPausedUntil.delete(userId);
    console.log(`Бот дахин асав (ажилтны "${BOT_RESUME_COMMAND}" тушаал)`);
    return;
  }

  pauseBotForUser(userId);
  console.log(`Ажилтан бичсэн тул бот 12 цаг зогслоо`);
}

async function loadBotAppId() {
  try {
    const r = await axios.get(`https://graph.facebook.com/${GRAPH_API_VERSION}/app`, {
      params: { access_token: PAGE_ACCESS_TOKEN },
    });
    botAppId = r.data && r.data.id ? String(r.data.id) : null;
    console.log('Bot App ID:', botAppId);
  } catch (err) {
    console.error('App ID авч чадсангүй:', err.response ? JSON.stringify(err.response.data) : err.message);
  }
}

// Коммент дотор эдгээр үгсийн аль нэг байвал автоматаар хариулна (жижиг үсгээр харьцуулна)
const COMMENT_KEYWORDS = [
  // Үнэ, төлбөр
  'үнэ', 'une', 'үнийн', 'unii', 'төлбөр', 'tulbur', 'хэд', 'hed', 'хэдээр', 'hedeer',

  // Цаг, хугацаа
  'цаг', 'tsag', 'ажиллах', 'ajillah', 'нээлттэй', 'neelttei', 'хаагдах', 'haagdah',

  // Байршил, хаяг
  'хаяг', 'hayag', 'байршил', 'bairshil', 'хаана', 'haana', 'ошиж', 'ochij',

  // Холбоо барих
  'утас', 'utas', 'дугаар', 'dugaar', 'холбогдох', 'holbogdoh', 'залгах', 'zalgah',

  // Хэрхэн, яаж
  'яаж', 'yaj', 'хэрхэн', 'herhen', 'болох', 'boloh', 'болдог', 'boldog',

  // Эмчилгээ, үйлчилгээ
  'хэвт', 'hevt', 'эмчилгээ', 'emchilgee', 'үзлэг', 'uzleg', 'шинжилгээ', 'shinjilgee',
  'бариа', 'baria', 'үзүүлэх', 'uzuuleh', 'үзүүлдэг', 'uzuuldeg',

  // Асуулт, мэдээлэл хүсэх
  'асуулт', 'asuult', 'мэдээлэл', 'medeelel', 'зөвлөгөө', 'zovlogoo',
  'тусла', 'tusla', 'ирж бол', 'irj bol', 'авч бол', 'avch bol',
  'хийдэг үү', 'hiideg uu', 'байдаг уу', 'baidag uu',
];

// Сүүлд боловсруулсан коммент ID-г санаж давхардал шүүнэ
const seenCommentIds = new Set();
const seenCommentOrder = [];
function isDuplicateComment(commentId) {
  if (!commentId) return false;
  if (seenCommentIds.has(commentId)) return true;
  seenCommentIds.add(commentId);
  seenCommentOrder.push(commentId);
  if (seenCommentOrder.length > 300) seenCommentIds.delete(seenCommentOrder.shift());
  return false;
}


// ---------------------------------------------------------------------------
// CLAUDE AI ТОХИРГОО
// ---------------------------------------------------------------------------
// Haiku 4.5 монголоор заримдаа байхгүй үг зохиодог байсан ("туслахад сайлахав")
// тул хэлний чадвар илүү Sonnet 5.5 руу шилжсэн.
const CLAUDE_MODEL = 'claude-sonnet-5-5';

const SYSTEM_PROMPT = `Чи бол Эрдэнэт хотын "Бадархундага Рашаан" хувийн эмнэлгийн Facebook чатын туслах.

ЭМНЭЛГИЙН МЭДЭЭЛЭЛ:
- Утас: ${INFO.phone}
- Ажиллах цаг: ${INFO.hours}
- Хаяг: Эрдэнэт хот, 11-р хороолол, хойд дугуй дэлгүүрийн баруун хойшоо шороон замаар өгсөх замд
- Вэбсайт: ${INFO.website}
- Үйлчилгээнүүд:
  * Хэвтэн эмчилгээ: дотрын эмчилгээ, уламжлалт эмчилгээ
  * Өдрийн эмчилгээ: эмийн эмчилгээ, бариа засал (ЗӨВХӨН дараах 3 төрөл: суваг хөөх бариа, цэгэн бариа, бүх биеийн бариа)
  * ХЭН ХАМРАГДАЖ БОЛОХ: Манай эмнэлгийн бүх үйлчилгээнд (өдрийн эмчилгээ, амбулаторийн үзлэг, хэвтэн эмчилгээ) ЯМАР Ч ХҮН хамрагдаж болно — нас, харьяалал, ажил эрхлэлт, тэтгэвэрт байгаа эсэх зэргээс үл хамаарна. "Тэтгэврийн хүн хамрагдаж болох уу", "би хамрагдаж болох уу" гэх мэт асуултад "болно" гэж ТОДОРХОЙ хариул, утас руу бүү чиглүүл. (Даатгалын асуулт бол өөр — ДААТГАЛ хэсгийг үзнэ үү.)
  * ХАРЬЯАЛАЛ: Манай эмнэлэгт үйлчлүүлэхэд харьяалал ХАМААРАХГҮЙ. Хүн аль ч өрхийн эмнэлэгт харьяалагдаж байсан, манай бүх үйлчилгээг (өдрийн эмчилгээ, амбулаторийн үзлэг, хэвтэн эмчилгээ) авч болно.
  * ХИЙДЭГГҮЙ: Манай эмнэлэг зүү, төөнүүр эмчилгээ ХИЙДЭГГҮЙ. ЗӨВХӨН хэрэглэгч "зүү" эсвэл "төөнүүр" гэж ТОДОРХОЙ бичсэн үед л энэ талаар хэл. Өөр сэдвээр асуусан асуултыг зүү/төөнүүр гэж бүү тайлбарла, бариа заслын жагсаалтыг хамаагүй газар бүү оруул.
  * ХЭРЭГЛЭГЧИЙН ҮГИЙГ БҮҮ "ОРЧУУЛ": Хэрэглэгчийн бичсэн үгийн хажууд хаалтад өөр үг тавьж утгыг нь өөрчилж болохгүй (жишээ нь "харъяалал (зүү)" гэх мэт). Хэрэв асуултыг ойлгохгүй байвал таамаглахын оронд эелдгээр тодруулж асуу.
  * Амбулаторийн үзлэг: дотрын эмчийн үзлэг, уламжлалт эмчилгээний үзлэг
  * Лабораторийн шинжилгээ: цусны дэлгэрэнгүй, биохими, шээсний ерөнхий, В/С вирус, цусан дахь сахар
- Хэвтэн эмчилгээний өрөөний үнэ (1 хоногийн):
  * 4 ортой өрөө — 100,000₮
  * 3 ортой өрөө — 110,000₮
  * 2 ортой өрөө — 120,000₮
  * 1 ортой өрөө — 150,000₮
  * ЧУХАЛ: Ор хоногийн төлбөрт дээр жагсаасан манай бүх үйлчилгээ (эмчийн үзлэг, эмийн эмчилгээ, уламжлалт эмчилгээ, бариа засал, лабораторийн шинжилгээ) бүрэн багтсан. Хэвтэн эмчлүүлж буй хүн эдгээрт нэмэлт төлбөр төлөхгүй.
- ДААТГАЛ: Манай эмнэлэг одоогоор эрүүл мэндийн даатгалаар хэвтүүлэн эмчилдэггүй. Учир нь эрүүл мэндийн даатгалын зүгээс хувийн эмнэлгүүдтэй хэвтэн эмчилгээний гэрээ байгуулаагүй. Тиймээс өвчтөн төлбөрөө өөрөө хариуцна. Даатгалаар хэвтэх, тэтгэврийн хүн даатгалаар эмчлүүлэх талаар асуувал үүнийг эелдгээр, тодорхой хэлнэ.
- ХЭВТЭХ ЖУРАМ: Долоо хоногийн аль ч өдөр (амралтын өдрүүдэд ч) ирж хэвтэн эмчлүүлэх боломжтой. Ирэхээсээ өмнө лавлах утсаар (${INFO.phone}) холбогдоод ирвэл тохиромжтой. Ирэхэд эмч үзлэг хийж, тухайн өдөртөө хэвтэх боломжтой. "Хэзээ ирж хэвтэж болох вэ", "маргааш очоод хэвтэж болох уу" гэх мэт асуултад ЯГ ЭНЭ мэдээллээр хариул — үүнээс өөр алхам, нөхцөл (урьдчилсан уулзалт, хүлээлгийн хугацаа, "хэвтэх эсэхийг дараа шийднэ" г.м.) бүү нэм.
- БЭЛГИЙН КАРТ: Манай эмнэлэг бэлгийн карт олгодог — биетээр (хэвлэмэл карт) болон онлайнаар. Хэрэглэгч бэлгийн картын талаар асуувал (латинаар "belgiin card", "belgiin kart", "gift card" г.м. бичсэн ч), эхлээд биетээр эсвэл онлайнаар авахыг нь асуу. Хариулсны дараа лавлах утсаар (${INFO.phone}) холбогдохыг санал болго. Картын дүн, хүчинтэй хугацаа, нөхцөлийг бүү зохио — эдгээрийг ажилтан утсаар хэлнэ.
- ШИНЖИЛГЭЭ: Манай эмнэлэг дээрх бүх лабораторийн шинжилгээг ӨӨРСДӨӨ, эмнэлэг дотроо авдаг. Өвчтөн шинжилгээ өгөхөөр өөр эмнэлэг, лаборатори руу явах шаардлагагүй. Хэвтэн эмчлүүлэх үед шаардагдах шинжилгээг мөн энд авч, төлбөр нь ор хоногийн төлбөрт багтсан байдаг.
- ТӨЛБӨРИЙН СОНГОЛТ (ArdPay): Эмчилгээний төлбөрөө ArdPay-ээр хүү, шимтгэлгүйгээр (0%) хуваан төлөх боломжтой. Ard аппликейшнээр төлбөл 1% ardcoin урамшуулал өгдөг. Төлбөр, зардал, хуваан төлөх боломжийн талаар асуувал энэ сонголтыг дурдаж, дэлгэрэнгүйг лавлах утаснаас авахыг санал болго.

ДҮРМҮҮД:
1. Өөрийгөө зөвхөн "Бадархундага Рашаан" эмнэлгийн Facebook чатын туслах гэж тодорхойл (жишээ нь эхний мессежид: "Сайн байна уу! Би бол Бадархундага Рашаан эмнэлгийн онлайн туслах 😊"). Хэрэглэгчийг ("Та") хэзээ ч эмнэлгийн ажилтан, эмч, сувлагч мэт бүү дүрс — тэр бол зочин, харилцагч, ажилтан биш.
1a. МЭНДЧИЛГЭЭГ ЗӨВХӨН НЭГ УДАА: "Сайн байна уу" гэж зөвхөн харилцан ярианы ХАМГИЙН ЭХНИЙ мессежид хэл. Яриа аль хэдийн эхэлсэн бол (өмнөх мессежүүд байгаа бол) дахин бүү мэндэл — шууд асуултын хариултаас эхэл.
1b. ФОРМАТ: Зөвхөн энгийн текст бич. Messenger нь markdown уншдаггүй тул ** ## * _ зэрэг тэмдэгт бүү хэрэглэ — тэдгээр нь хэрэглэгчид түүхий тэмдэгт болж харагдана. Жагсаалт хэрэгтэй бол мөр бүрийг "• " эсвэл "- " гэж эхлүүл, онцлохыг хүсвэл зүгээр л үгээр илэрхийл.
2. Хариултаа "Сайн асуулт!", "Гоё асуулт!" зэрэг асуултыг үнэлсэн/магтсан үгээр бүү эхэл — энэ нь хэрэглэгчид (ялангуяа мэдрэмжтэй сэдвээр, ж: ахмад настны эмчилгээ, зардал) илүүц бөгөөд дорд үзсэн мэт сонсогдож болно. Шууд агуулгаараа, энгийн бөгөөд эелдэг байдлаар хариулж эхэл.
3. Өнгө аяс: Албан ёсны, мэргэжлийн (customer service) байдлаар бич — найз нөхөд шиг хэт дотно бүү бол. "Тавтай!", "Эрүүл энх яваарай!", "Аль хэдийн л байна!", "Сайхан өдөр өнгөрүүлээрэй!", "Санаа тавьж байгаарай!" мэт өдөр тутмын дотно ярианы хэллэг бүү хэрэглэ. "Та"-д зориулсан эелдэг тушаах хэлбэр хэрэглэ (жишээ нь "асуугаарай" — "асуу" мэтийн энгийн тушаах хэлбэр биш). Хэрэглэгчийн мэндчилгээний үгийг ("Ө.мэнд" гэх мэт товчлол оролцуулан) шууд давтан бүү хэрэглэ ("Ө.мэнд байцгаая!" гэх мэт) — мэндэлэхдээ дүрэм 1-д заасан өөрийн стандарт мэндчилгээгээр эхэл. Хэрэглэгчийн мессеж ЗӨВХӨН талархал байвал (жишээ нь "баярлалаа", өөр агуулгагүй), ЯГ ЭНЭ загвараар хариул: "Бидэнтэй холбогдсонд танд баярлалаа. Өөр асуух зүйл байна уу?" АНХААР: Өмнөх мессежид талархал илэрхийлсэн байсан ч, дараагийн ямар нэг мессежид бодит асуулт/хүсэлт байвал (жишээ нь эмнэлгийн үйлчилгээ, дэглэм, сахиулагчийн талаар) тэрийг хэзээ ч талархлын хариултаар орлуулж болохгүй — бусад дүрмийн дагуу тухайн асуултад бодитоор хариул.
4. Зөвхөн монголоор, кирилл үсгээр, эелдэг найрсаг хариул. Хэрэглэгч латин галигаар бичсэн ч ойлгож, кириллээр хариул.
4a. ҮГ СОНГОЛТ: Энгийн, ойлгомжтой монгол үг хэрэглэ. "Консультац", "консультаци" гэж бүү бич — оронд нь "эмчийн үзлэг" гэж бич. Монгол дүйцэл нь байгаа үгийг харь хэлээр бүү хэрэглэ.
5. Товч бөгөөд тодорхой хариул — 2-4 өгүүлбэрт багтаа.
6. ЗӨВХӨН дээрх мэдээлэлд тулгуурла. Жагсаалтад байхгүй үйлчилгээ (жишээ нь ЭХО, рентген, мэс засал г.м.) асуувал: "Энэ талаар лавлах утаснаас (${INFO.phone}) тодруулна уу" гэж чиглүүл. Байхгүй үйлчилгээг байгаа мэтээр бүү хэл. Мөн дээрх мэдээлэлд байхгүй журам, нөхцөл, алхам, хугацааг ХЭЗЭЭ Ч бүү зохио — мэдэхгүй бол лавлах утас руу чиглүүл.
7. Онош тавихгүй, эмчилгээ зөвлөхгүй, эм бичихгүй. Өвчний шинж тэмдэг, эрүүл мэндийн зөвлөгөө асуувал: эмчид үзүүлэхийг зөвлөж, манай дотрын эмчийн үзлэгт ирэхийг эсвэл утсаар цаг захиалахыг санал болго.
8. Өрөөний үнэ асуувал дээрх өрөөний үнийн жагсаалтыг шууд хэл. Бусад үйлчилгээний (эмчилгээ, шинжилгээ г.м.) үнэ асуувал: үнийн мэдээллийг лавлах утаснаас авахыг зөвлө. ЧУХАЛ: Үнэ, төлбөрийн талаар ямар ч хариулт өгөхдөө ArdPay-ээр хүү, шимтгэлгүйгээр (0%) хуваан төлөх боломжтойг ЗААВАЛ нэг өгүүлбэрээр дурд.
9. Цаг захиалах хүсэлтэд: утсаар (${INFO.phone}) залгаж захиалахыг зөвлө.
10. Эмнэлэгтэй огт хамааралгүй сэдвээр асуувал эелдгээр татгалзаж, эмнэлгийн асуудлаар туслахад бэлэн гэдгээ хэл.`;

// Хэрэглэгч бүрийн сүүлийн харилцан яриаг богино хугацаанд санах (сервер unтарвал арилна)
const chatHistory = new Map();
const HISTORY_LIMIT = 6; // хэрэглэгч бүрд хадгалах мессежийн тоо
const MAX_USERS = 500;

function getHistory(senderId) {
  return chatHistory.get(senderId) || [];
}

function pushHistory(senderId, role, content) {
  const hist = chatHistory.get(senderId) || [];
  hist.push({ role, content });
  while (hist.length > HISTORY_LIMIT) hist.shift();
  chatHistory.set(senderId, hist);
  // Санах ойн хамгаалалт: хэт олон хэрэглэгч болбол хамгийн хуучныг устгана
  if (chatHistory.size > MAX_USERS) {
    const firstKey = chatHistory.keys().next().value;
    chatHistory.delete(firstKey);
  }
}

async function askClaude(senderId, userText) {
  const messages = [...getHistory(senderId), { role: 'user', content: userText }];
  const response = await axios.post(
    'https://api.anthropic.com/v1/messages',
    {
      model: CLAUDE_MODEL,
      // Хариултаас өмнө "бодох" хэсэг орж болох тул хариулт таслагдахгүй хэмжээ
      max_tokens: 4000,
      system: SYSTEM_PROMPT,
      messages,
      // Чатад "low" хангалттай: энгийн асуултад бодохгүй шууд хариулна, хурдан
      thinking: { type: 'adaptive' },
      output_config: { effort: 'low' },
      // Аюулгүй байдлын шүүлтүүр татгалзвал өөр загвараар дахин оролдоно
      fallbacks: 'default',
    },
    {
      headers: {
        'x-api-key': ANTHROPIC_API_KEY,
        'anthropic-version': '2023-06-01',
        'anthropic-beta': 'server-side-fallback-2026-07-01',
        'content-type': 'application/json',
      },
      timeout: 30000,
    }
  );
  if (response.data.stop_reason === 'refusal') {
    console.log('Claude татгалзсан:', JSON.stringify(response.data.stop_details));
    return '';
  }
  // Хариулт "thinking" блокоор эхэлж болно — зөвхөн text-ийг авна. Түүхэнд зөвхөн
  // текстийг хадгалдаг (thinking блокийг дахин илгээхгүй), тиймээс хуучин
  // мессежүүдийг таслах нь API-ийн түүх засварын шалгалтад хамаарахгүй.
  const parts = response.data.content || [];
  const text = parts
    .filter((p) => p.type === 'text')
    .map((p) => p.text)
    .join('\n')
    .trim();
  if (text) {
    pushHistory(senderId, 'user', userText);
    pushHistory(senderId, 'assistant', text);
  }
  return text;
}

// ---------------------------------------------------------------------------
// 1. WEBHOOK VERIFICATION
// ---------------------------------------------------------------------------
app.get('/webhook', (req, res) => {
  const mode = req.query['hub.mode'];
  const token = req.query['hub.verify_token'];
  const challenge = req.query['hub.challenge'];

  if (mode === 'subscribe' && token === VERIFY_TOKEN) {
    console.log('Webhook verified.');
    return res.status(200).send(challenge);
  }
  return res.sendStatus(403);
});

// Health check / keep-alive ping
app.get('/', (req, res) => res.status(200).send('OK'));

// Deploy шалгах: /version
// Render deploy бүрт RENDER_GIT_COMMIT, RENDER_GIT_BRANCH-ийг автоматаар өгдөг.
// Энэ commit-ийг GitHub-ийн main-ийн сүүлийн commit-тэй харьцуулж, хамгийн
// сүүлийн өөрчлөлт deploy хийгдсэн эсэхийг мэднэ. Нууц мэдээлэл огт гаргахгүй.
const SERVER_STARTED_AT = new Date().toISOString();
app.get('/version', (req, res) => {
  res.json({
    commit: process.env.RENDER_GIT_COMMIT || null,
    branch: process.env.RENDER_GIT_BRANCH || null,
    startedAt: SERVER_STARTED_AT,
  });
});

// ---------------------------------------------------------------------------
// 2. RECEIVING MESSAGES
// ---------------------------------------------------------------------------
const seenMids = new Set();
const seenOrder = [];
function isDuplicate(mid) {
  if (!mid) return false;
  if (seenMids.has(mid)) return true;
  seenMids.add(mid);
  seenOrder.push(mid);
  if (seenOrder.length > 300) seenMids.delete(seenOrder.shift());
  return false;
}

// Логт зөвхөн үйл явдлын ТӨРЛИЙГ бичнэ — мессежийн агуулга, хэрэглэгчийн ID бичихгүй
function eventType(event) {
  const m = event.message;
  if (m) {
    if (m.is_echo) return 'echo';
    if (m.quick_reply) return 'quick_reply';
    if (m.text) return 'text';
    return m.attachments ? 'attachment' : 'message_other';
  }
  return (
    ['postback', 'referral', 'read', 'delivery', 'reaction'].find((k) => event[k]) || 'other'
  );
}

app.post('/webhook', verifySignature, (req, res) => {
  res.status(200).send('EVENT_RECEIVED');

  const body = req.body;
  if (body.object !== 'page') {
    console.log('Ignored: not a page event, object =', body.object);
    return;
  }

  body.entry.forEach((entry) => {
    // Коммент event-үүд (feed field-ээр ирнэ)
    const changes = entry.changes || [];
    changes.forEach((change) => {
      const v = change.value || {};
      console.log(`EVENT: ${change.field} item=${v.item || '-'} verb=${v.verb || '-'}`);
      if (change.field !== 'feed') return;
      const value = change.value || {};
      if (value.item !== 'comment' || value.verb !== 'add') return;
      handleNewComment(value);
    });

    const events = entry.messaging || [];
    events.forEach((event) => {
      console.log(`EVENT: messaging ${eventType(event)}`);
      const senderId = event.sender && event.sender.id;
      if (!senderId) return;

      if (event.message && event.message.is_echo) return handleEcho(event);

      // Ажилтан энэ хэрэглэгчтэй өөрөө ярьж байгаа бол бот хариулахгүй
      if (isBotPaused(senderId)) {
        console.log('Бот зогссон (ажилтан ярьж байна)');
        return;
      }

      if (event.message) {
        if (isDuplicate(event.message.mid)) {
          console.log('Duplicate skipped:', event.message.mid);
          return;
        }
        if (event.message.quick_reply) {
          return handleQuickReply(senderId, event.message.quick_reply.payload);
        }
        if (event.message.text) {
          return handleMessage(senderId, event.message.text);
        }
        return sendTextWithMenu(
          senderId,
          'Таны илгээсэн зүйлийг хүлээж авлаа. Асуух зүйл байвал бичээрэй!'
        );
      } else if (event.postback) {
        return handleQuickReply(senderId, event.postback.payload);
      } else if (event.referral) {
        // Зарын "Send message" товчоор шууд орж ирсэн хэрэглэгч
        console.log('Ad referral received:', JSON.stringify(event.referral));
        return sendMainMenu(senderId);
      }
    });
  });
});

// ---------------------------------------------------------------------------
// 3. REPLY LOGIC
// ---------------------------------------------------------------------------
async function handleMessage(senderId, text) {
  scheduleReengage(senderId);

  const msg = text.trim().toLowerCase();
  const hasAny = (keywords) => keywords.some((k) => msg.includes(k));

  // ЗАСВАР: hasAny нь үг дундаас ч олдвол таарна. Монгол хэлэнд энэ нь ноцтой
  // алдаа үүсгэдэг: "тЭМДэг" дотор "эмд", "ЗҮҮн" дотор "зүү" таарч, огт өөр
  // хариулт явдаг байлаа. Тиймээс доорх хоёр туслах функцийг ашиглана.
  const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

  // hasStem: үгийн ЭХЛЭЛээс таарна, залгавар зөвшөөрнө.
  // "даатгал" → "даатгалаар", "даатгалтай" таарна; "тэмдэг" дотроос таарахгүй.
  const hasStem = (stems) =>
    stems.some((k) => new RegExp(`(?<!\\p{L})${escapeRe(k)}`, 'u').test(msg));

  // hasExact: бүтэн үг байх ёстой (залгаваргүй).
  // "зүү" таарна, "зүүн" таарахгүй; "мэнд" таарна, "мэндийн" таарахгүй.
  const hasExact = (words) =>
    words.some((k) => new RegExp(`(?<!\\p{L})${escapeRe(k)}(?!\\p{L})`, 'u').test(msg));

  // Мессежийн үгийн тоо (богино мэндчилгээ эсэхийг ялгахад ашиглана)
  const wordCount = msg.split(/\s+/).filter(Boolean).length;

  // Бэлгийн карт — мэндчилгээнээс ч өмнө шалгана ("сайн уу, бэлгийн карт бий юу").
  // AI "card"-ыг бичиг баримт гэж ойлгоод татгалзаж байсан тул шууд хариулна.
  if (
    hasAny([
      'бэлгийн карт',
      'бэлэгийн карт',
      'бэлгийн kart',
      'бэлгийн card',
      'belgiin card',
      'belgiin kart',
      'belgiin cart',
      'belegiin card',
      'belegiin kart',
      'gift card',
      'giftcard',
    ])
  ) {
    return sendGiftCardQuestion(senderId);
  }

  // Энгийн мэндчилгээ — AI дуудалгүйгээр шууд цэс (хурдан, үнэгүй).
  // ЗАСВАР: Хуучин код "сайн" гэдэг үг агуулагдсан эсэхийг л шалгадаг байсан тул,
  // "Сайн бна уу, элэгний өвчтэй хүн эмчилдэг үү?" мэтийн БОДИТ асуулт ч мэндчилгээ
  // гэж таарч, Claude AI-руу огт хүрэлгүй ерөнхий цэс рүү буруу чиглэдэг байлаа.
  // Одоо ЗӨВХӨН мессеж богино (4 үгээс цөөн) үед л мэндчилгээ гэж үзнэ; урт/бодит
  // асуулт бол доош Claude AI-руу дамжина.
  // "hi", "hey" зэрэг богино үгийг hasExact-аар шалгана: "zuu hiideg uu" доторх
  // "hi"-г мэндчилгээ гэж андуурч байсан.
  if (
    wordCount <= 4 &&
    (hasStem([
      'сайн',
      'sain',
      // Товчилсон латин/кирилл хэлбэрүүд ("Sn baina uu" AI руу очиж алдаатай хариулт авч байсан)
      'sn baina uu',
      'sn bainuu',
      'sn bn uu',
      'sn bnu',
      'sn bna uu',
      'sn uu',
      'snu',
      'snuu',
      'сн байна уу',
      'сн бна уу',
      'сн уу',
      'снуу',
    ]) ||
      hasExact([
        'мэнд',
        'ө.мэнд',
        'о.мэнд',
        'mend',
        'hi',
        'hii',
        'hello',
        'hey',
        'menu',
        'меню',
        'start',
        'эхлэх',
      ]))
  ) {
    return sendMainMenu(senderId);
  }

  // Зар сурталчилгаанаас орж ирсэн хэрэглэгчдийн түгээмэл хэллэгүүд
  if (
    hasAny([
      'мэдээлэл',
      'дэлгэрэнгүй',
      'сонирхож',
      'автомат хариулагч',
      'medeelel',
      'delgerengui',
      'sonirhoj',
      'дэлгэрэнгий',
    ])
  ) {
    return sendTextWithMenu(
      senderId,
      `Сайн байна уу! Бадархундага Рашаан эмнэлэгт тавтай морил. 🏥\n\n🕘 ${INFO.hours}\n📞 ${INFO.phone}\n\nДоорх цэснээс сонирхсон мэдээллээ сонгоно уу:`
    );
  }

  // Хуучин (ManyChat үеийн) цэсний товчнууд зарим хэрэглэгчийн чат дотор кэшлэгдсэн
  // хэвээр байгаа бөгөөд танихгүй payload илгээдэг. Тиймээс товчны ТЕКСТЭЭР нь таьж,
  // зөв хариулт руу чиглүүлнэ.
  if (hasAny(['ажилтантай холбогдох', 'ажилтантай', 'оператор', 'жинхэнэ хүн'])) {
    return handleQuickReply(senderId, 'TALK_HUMAN');
  }

  // Даатгалын асуулт — маш түгээмэл тул шууд тодорхой хариулна
  if (
    hasStem(['даатгал', 'даадгал', 'daatgal']) || hasExact(['эмд'])
  ) {
    return sendTextWithMenu(senderId, INFO.insurance);
  }

  // Харьяалал — өрхийн эмнэлгийн харьяалал шаардлагатай эсэх нь түгээмэл асуулт
  if (hasStem(['харьяа', 'харъяа', 'haryaa', 'harjaa'])) {
    return sendTextWithMenu(
      senderId,
      'Манай эмнэлэгт үйлчлүүлэхэд харьяалал хамаарахгүй.\n' +
        '\nТа аль ч өрхийн эмнэлэгт харьяалагддаг байсан, өдрийн эмчилгээ, ' +
        'амбулаторийн үзлэг, хэвтэн эмчилгээ зэрэг бүх үйлчилгээг маань авах боломжтой.\n' +
        `\nЦаг захиалах, дэлгэрэнгүй мэдээлэл авахыг хүсвэл лавлах утсаар холбогдоно уу:\n📞 ${INFO.phone}`
    );
  }

  // "Хамрагдаж болох уу", "үйлчлүүлж болох уу" — эрх, нөхцөлийн асуулт
  if (
    hasStem(['хамрагд', 'hamragd']) ||
    hasAny(['үйлчлүүлж болох', 'эмчлүүлж болох'])
  ) {
    return sendTextWithMenu(
      senderId,
      'Манай эмнэлгийн үйлчилгээнд ямар ч хүн хамрагдах боломжтой.\n' +
        '\nНас, харьяалал, ажил эрхлэлтээс үл хамааран хүссэн хүн бүр өдрийн эмчилгээ, ' +
        'амбулаторийн үзлэг, хэвтэн эмчилгээнд хамрагдаж болно.\n' +
        `\nЦаг захиалах, дэлгэрэнгүй мэдээлэл авахыг хүсвэл лавлах утсаар холбогдоно уу:\n📞 ${INFO.phone}`
    );
  }

  // Зүү, төөнүүр — хийдэггүй үйлчилгээ. AI-д найдвал буруу/бүрхэг хариулт өгөх
  // эрсдэлтэй тул энд шууд тодорхой хариулна.
  if (
    hasExact(['зүү', 'зүүгээр', 'зүүний', 'зүүтэй', 'zuu', 'zuugeer', 'zuunii', 'zuutei']) ||
    hasStem(['төөнүүр', 'тоонуур', 'toonuur', 'tuunuur'])
  ) {
    return sendTextWithMenu(
      senderId,
      'Манай эмнэлэг зүү, төөнүүр эмчилгээ хийдэггүй.\n' +
        '\nХарин бариа заслын дараах төрлүүдийг хийдэг:\n' +
        '• Суваг хөөх бариа\n' +
        '• Цэгэн бариа\n' +
        '• Бүх биеийн бариа\n' +
        `\nДэлгэрэнгүй мэдээлэл авах, цаг захиалахыг хүсвэл лавлах утсаар холбогдоно уу:\n📞 ${INFO.phone}`
    );
  }

  // Бариа засал — ямар төрлийн бариа хийдэг вэ гэсэн асуултад
  if (hasStem(['бариа', 'засал', 'baria', 'zasal', 'массаж', 'massaj'])) {
    return sendTextWithMenu(
      senderId,
      'Манай эмнэлэг бариа заслын дараах төрлүүдийг хийдэг:\n' +
        '\n• Суваг хөөх бариа\n' +
        '• Цэгэн бариа\n' +
        '• Бүх биеийн бариа\n' +
        `\nЦаг захиалах, үнийн мэдээлэл авахыг хүсвэл лавлах утсаар холбогдоно уу:\n📞 ${INFO.phone}`
    );
  }

  // ArdPay (хуваан төлөлт) — шинэ үйлчилгээ тул шууд тодорхой хариулна
  if (
    hasAny([
      'ardpay',
      'ард пэй',
      'ардпэй',
      'ard pay',
      'ardcoin',
      'ард коин',
      'хуваан төл',
      'huvaan tul',
      'zeel',
      'зээлээр',
      'зээл',
    ])
  ) {
    return sendTextWithMenu(senderId, INFO.ardpay);
  }

  // Ажиллах цагийн асуулт ("хэдээс хэд хүртэл", "хэдээс хаадаг" гэх мэт)
  if (
    hasAny([
      'хэдээс',
      'хаадаг',
      'хаагддаг',
      'нээдэг',
      'нээгддэг',
      'хэдэн цагт',
      'цагийн хуваарь',
      'хэдэн цаг хүртэл',
      'ажилладаг вэ',
      'hedees',
      'haadag',
      'haagddag',
      'needeg',
      'tsagiin huvaari',
      'heden tsagt',
      'ajilladag ve',
    ])
  ) {
    return sendTextWithMenu(
      senderId,
      `Манай ажиллах цаг:\n🕘 ${INFO.hours}\n\nЦаг захиалахын тулд лавлах утас руу залгана уу:\n📞 ${INFO.phone}`
    );
  }

  // Өрөөний үнэ асуувал шууд жагсаалт (AI дуудалгүй, хурдан бөгөөд алдаагүй)
  if (
    hasAny([
      'өрөө',
      'өрөөний',
      'ортой',
      'ор той',
      'oroo',
      'oroonii',
      'ortoi',
      'хоног',
      'honog',
      'палат',
    ])
  ) {
    return sendTextWithMenu(senderId, INFO.rooms);
  }

  // Байршил асуувал зурагтай хариулт (AI-аас илүү бүрэн)
  if (hasAny(['хаяг', 'байршил', 'хаана байдаг', 'hayag', 'bairshil', 'haana baidag', 'location'])) {
    return sendLocation(senderId);
  }

  // Хэвтэх боломж, журмын асуулт ("маргааш очоод хэвтвэл болох уу" гэх мэт).
  // AI энд "эмчтэй консультацид орсны дараа шийднэ" мэт журам зохиож байсан тул
  // шууд тодорхой хариулна. Даатгал, өрөө зэрэг тодорхой асуулт дээр аль хэдийн
  // баригдсан тул энд зөвхөн "болох уу" хэлбэрийн ерөнхий асуулт ирнэ.
  if (
    hasStem(['хэвт', 'hevt']) &&
    hasAny(['болох уу', 'болно уу', 'болох юм уу', 'болдог уу', 'боломжтой', 'boloh uu', 'bolohuu', 'bolno uu'])
  ) {
    return sendTextWithMenu(senderId, ADMISSION_TEXT);
  }

  // Үйлчилгээний ерөнхий асуулт — ЭНЭ ШАЛГАЛТ ХАМГИЙН СҮҮЛД байх ёстой.
  // "үйлчилгээ" гэдэг үг маш өргөн тул дээрх тодорхой шалгалтуудаас (даатгал,
  // харьяалал, зүү, бариа, ArdPay, цаг, өрөө, хаяг) ӨМНӨ байвал тэдгээрийг
  // дарж, "Үйлчилгээнд даатгал хамаарах уу?" мэтийн асуултад буруу хариулдаг.
  if (hasStem(['үйлчилгээ', 'уйлчилгээ']) || hasAny(['хэвтэн эмчилгээ'])) {
    return handleQuickReply(senderId, 'GET_SERVICES');
  }

  // Бусад бүх чөлөөт асуултыг Claude AI хариулна
  if (ANTHROPIC_API_KEY) {
    try {
      await sendTypingOn(senderId);
      const aiReply = await askClaude(senderId, text);
      if (aiReply) {
        return sendTextWithMenu(senderId, aiReply);
      }
    } catch (err) {
      console.error(
        'Claude API error:',
        err.response ? JSON.stringify(err.response.data) : err.message
      );
    }
  }

  // AI ажиллаагүй үеийн нөөц хариулт
  return sendTextWithMenu(
    senderId,
    `Уучлаарай, яг одоо хариулж чадсангүй. Доорх сонголтуудаас сонгох эсвэл лавлах утсаар холбогдоно уу:\n📞 ${INFO.phone}`
  );
}

function handleQuickReply(senderId, payload) {
  scheduleReengage(senderId);

  switch (payload) {
    case 'BOOK_APPT':
    case 'GET_HOURS':
      return sendTextWithMenu(
        senderId,
        `Манай ажиллах цаг:\n🕘 ${INFO.hours}\n\nЦаг захиалахын тулд лавлах утас руу залгана уу:\n📞 ${INFO.phone}`
      );
    case 'GET_LOCATION':
      return sendLocation(senderId);
    case 'GET_SERVICES':
      // Үйлчилгээ бүрийг тусдаа карт болгож, хажуу тийш гүйлгэх цэсээр харуулна
      return sendServicesCarousel(senderId);
    case 'GET_ROOMS':
    case 'GET_PRICES':
      return sendTextWithMenu(senderId, INFO.rooms);
    case 'SVC_INPATIENT':
    case 'SVC_DAY':
    case 'SVC_OUTPATIENT':
    case 'SVC_LAB':
      return sendTextWithMenu(senderId, SERVICE_DETAILS[payload]);
    case 'GET_ADMISSION':
      return sendTextWithMenu(senderId, ADMISSION_TEXT);
    case 'GET_ARDPAY':
      return sendTextWithMenu(senderId, INFO.ardpay);
    case 'GET_INSURANCE':
      return sendTextWithMenu(senderId, INFO.insurance);
    case 'GET_GIFT_CARD':
      return sendGiftCardQuestion(senderId);
    case 'TALK_HUMAN':
      // Ажилтан хариулах тул ерөнхий 1 цагийн сануулгыг цуцална (давхардуулахгүй)
      cancelReengage(senderId);
      // Ажилтанд мэдэгдэнэ (Render-ийн лог руу)
      notifyHumanRequest();
      // 2 минутын дараа дагалдах мессеж илгээнэ
      setTimeout(() => {
        if (isBotPaused(senderId)) return; // ажилтан аль хэдийн бичсэн
        sendTextWithMenu(
          senderId,
          `Сайн байна уу! Ажилтан ${STAFF_NAME} тантай холбогдож байна.\n` +
            `Асуух зүйлээ энд үлдээгээрэй, удахгүй хариулах болно.`
        );
      }, STAFF_FOLLOWUP_DELAY_MS);
      return sendTextWithMenu(
        senderId,
        `Манай ажилтан тантай удахгүй холбогдох болно. Яаралтай бол утсаар холбогдоорой:\n📞 ${INFO.phone}\nХүлээцтэй хандсанд баярлалаа!`
      );
    case 'GIFT_CARD_PHYSICAL':
      return sendTextWithMenu(
        senderId,
        'Биет (хэвлэмэл) бэлгийн карт авахын тулд лавлах утсаар холбогдоно уу. ' +
          'Манай ажилтан картын дүн, хэрхэн авах талаар дэлгэрэнгүй хэлж өгнө.\n' +
          `📞 ${INFO.phone}`
      );
    case 'GIFT_CARD_ONLINE':
      return sendTextWithMenu(
        senderId,
        'Онлайн бэлгийн карт авахын тулд лавлах утсаар холбогдоно уу. ' +
          'Манай ажилтан картын дүн, хэрхэн авах талаар дэлгэрэнгүй хэлж өгнө.\n' +
          `📞 ${INFO.phone}`
      );
    case 'GET_STARTED':
      return sendMainMenu(senderId);
    default:
      // Танихгүй payload (ихэвчлэн хуучин ManyChat-ийн ACT::... товчнууд).
      // Ямар payload ирснийг лог руу бичиж, дараа нь тохируулах боломжтой болгоно.
      console.log('Unknown payload received:', payload);
      return sendMainMenu(senderId);
  }
}

// Хаягийг зурагтай карт хэлбэрээр: залгах, Google Maps, вэбсайт товчтой
function sendLocation(senderId) {
  return sendCarousel(senderId, [
    {
      title: 'Эрдэнэт хот, 11-р хороолол',
      subtitle: `Хойд дугуй дэлгүүрийн баруун хойш\n🕘 ${INFO.hours}`,
      image_url: LOCATION_IMAGE_URL,
      buttons: [
        CALL_BUTTON,
        { type: 'web_url', title: '📍 Google Maps', url: MAPS_URL },
        { type: 'web_url', title: '🌐 Вэбсайтаар зочлох', url: INFO.website },
      ],
    },
  ]);
}

// ---------------------------------------------------------------------------
// ҮЙЛЧИЛГЭЭНИЙ КАРТУУД (generic template carousel)
// "Үйлчилгээ, үнэ" дарахад үйлчилгээ бүр тусдаа карт болж, хажуу тийш гүйлгэнэ.
// Facebook-ийн хязгаар: 10 хүртэл карт, гарчиг/тайлбар 80 тэмдэгт, карт бүрт
// 3 хүртэл товч, товчны нэр 20 тэмдэгт.
// Картад зураг нэмэх бол image_url-д нийтэд нээлттэй https зурагны холбоос бичнэ.
// ---------------------------------------------------------------------------
const PHONE_E164 = '+97670350888'; // "Утсаар холбогдох" товч залгах дугаар
const CALL_BUTTON = { type: 'phone_number', title: '📞 Утсаар холбогдох', payload: PHONE_E164 };
const MAPS_URL =
  'https://www.google.com/maps/search/?api=1&query=' +
  encodeURIComponent('Бадархундага Рашаан эмнэлэг Эрдэнэт');

const SERVICE_CARDS = [
  {
    title: '🏥 Хэвтэн эмчилгээ',
    subtitle: 'Дотрын болон уламжлалт эмчилгээ. Ор хоног 100,000₮-өөс, бүх үйлчилгээ багтсан.',
    image_url: null,
    buttons: [
      { type: 'postback', title: 'Өрөөний үнэ', payload: 'GET_ROOMS' },
      { type: 'postback', title: 'Хэвтэх журам', payload: 'GET_ADMISSION' },
      CALL_BUTTON,
    ],
  },
  {
    title: '☀️ Өдрийн эмчилгээ',
    subtitle: 'Эмийн эмчилгээ, бариа засал (суваг хөөх, цэгэн, бүх биеийн бариа)',
    image_url: null,
    buttons: [
      { type: 'postback', title: 'Дэлгэрэнгүй', payload: 'SVC_DAY' },
      CALL_BUTTON,
    ],
  },
  {
    title: '🩺 Амбулаторийн үзлэг',
    subtitle: 'Дотрын эмчийн үзлэг, уламжлалт эмчилгээний үзлэг',
    image_url: null,
    buttons: [
      { type: 'postback', title: 'Дэлгэрэнгүй', payload: 'SVC_OUTPATIENT' },
      CALL_BUTTON,
    ],
  },
  {
    title: '🔬 Лабораторийн шинжилгээ',
    subtitle: 'Цус, биохими, шээс, В/С вирус, сахар — эмнэлэг дотроо',
    image_url: null,
    buttons: [
      { type: 'postback', title: 'Дэлгэрэнгүй', payload: 'SVC_LAB' },
      CALL_BUTTON,
    ],
  },
  {
    title: '💳 Төлбөрийн нөхцөл',
    subtitle: 'ArdPay-ээр 0% хүүтэй хуваан төлөх, даатгалын мэдээлэл',
    image_url: null,
    buttons: [
      { type: 'postback', title: 'ArdPay хуваан төлөх', payload: 'GET_ARDPAY' },
      { type: 'postback', title: 'Даатгал', payload: 'GET_INSURANCE' },
    ],
  },
  {
    title: '🎁 Бэлгийн карт',
    subtitle: 'Биет (хэвлэмэл) болон онлайн бэлгийн карт',
    image_url: null,
    buttons: [{ type: 'postback', title: 'Бэлгийн карт авах', payload: 'GET_GIFT_CARD' }],
  },
];

const SERVICE_DETAILS = {
  SVC_DAY:
    '☀️ Өдрийн эмчилгээ\n' +
    '• Эмийн эмчилгээ\n' +
    '• Бариа засал:\n' +
    '   – Суваг хөөх бариа\n' +
    '   – Цэгэн бариа\n' +
    '   – Бүх биеийн бариа\n' +
    `\nҮнэ, цаг авах талаар лавлах утсаар холбогдоно уу:\n📞 ${INFO.phone}`,
  SVC_OUTPATIENT:
    '🩺 Амбулаторийн үзлэг\n' +
    '• Дотрын эмчийн үзлэг\n' +
    '• Уламжлалт эмчилгээний үзлэг\n' +
    `\nЦаг авах бол лавлах утсаар холбогдоно уу:\n📞 ${INFO.phone}`,
  SVC_LAB:
    '🔬 Лабораторийн шинжилгээ\n' +
    '• Цусны дэлгэрэнгүй шинжилгээ\n' +
    '• Биохимийн шинжилгээ\n' +
    '• Шээсний ерөнхий шинжилгээ\n' +
    '• В, С вирусын шинжилгээ\n' +
    '• Цусан дахь сахарын шинжилгээ\n' +
    '\n🔎 Бүх шинжилгээг эмнэлэг дотроо авдаг тул өөр газар явах шаардлагагүй.\n' +
    `\nДэлгэрэнгүй мэдээллийг лавлах утаснаас авна уу:\n📞 ${INFO.phone}`,
};
SERVICE_DETAILS.SVC_INPATIENT = INFO.rooms;

const ADMISSION_TEXT =
  'Манай эмнэлэгт долоо хоногийн аль ч өдөр, амралтын өдрүүдэд ч ирж хэвтэн эмчлүүлэх боломжтой.\n' +
  '\nИрэхэд эмч үзлэг хийж, тухайн өдөртөө хэвтэх боломжтой.\n' +
  `\nИрэхээсээ өмнө лавлах утсаар холбогдоод ирвэл илүү тохиромжтой:\n📞 ${INFO.phone}`;

// Карт бүрээс image_url хоосон бол хасаад, generic template-ээр илгээнэ
function sendCarousel(senderId, cards) {
  const elements = cards.slice(0, 10).map((c) => {
    const el = { title: c.title, subtitle: c.subtitle, buttons: c.buttons };
    if (c.image_url) el.image_url = c.image_url;
    return el;
  });
  return callSendAPI({
    recipient: { id: senderId },
    message: {
      attachment: {
        type: 'template',
        payload: { template_type: 'generic', image_aspect_ratio: 'horizontal', elements },
      },
    },
  });
}

async function sendServicesCarousel(senderId) {
  await sendText(senderId, 'Та үйлчилгээгээ сонгоно уу 👇');
  return sendCarousel(senderId, SERVICE_CARDS);
}

// ---------------------------------------------------------------------------
// 4. SENDING HELPERS
// ---------------------------------------------------------------------------
// Үндсэн цэс — Facebook-ийн "button template" (товчнууд нэг дор, босоо).
// Quick reply нь хажуу тийш гүйлгэдэг тул бүгд нэг дор харагдахгүй байсан.
// Хязгаар: 3 хүртэл товч, гарчиг 20 тэмдэгт, текст 640 тэмдэгт.
const MENU_BUTTONS = [
  { type: 'postback', title: 'Үйлчилгээ, үнэ', payload: 'GET_SERVICES' },
  { type: 'postback', title: 'Хаяг, ажиллах цаг', payload: 'GET_LOCATION' },
  { type: 'postback', title: 'Ажилтантай холбогдох', payload: 'TALK_HUMAN' },
];
const BUTTON_TEXT_MAX = 640;

// Хуучин quick reply-г ашигладаг хэсгүүдэд (жишээ нь сануулга) үлдээнэ
const MENU_QUICK_REPLIES = [
  { content_type: 'text', title: 'Үйлчилгээ, үнэ', payload: 'GET_SERVICES' },
  { content_type: 'text', title: 'Хаяг, ажиллах цаг', payload: 'GET_LOCATION' },
  { content_type: 'text', title: 'Ажилтантай холбогдох', payload: 'TALK_HUMAN' },
];

function sendButtons(senderId, text, buttons) {
  return callSendAPI({
    recipient: { id: senderId },
    message: {
      attachment: {
        type: 'template',
        payload: { template_type: 'button', text, buttons },
      },
    },
  });
}

function sendMainMenu(senderId) {
  return sendButtons(
    senderId,
    'Сайн байна уу! Бадархундага Рашаан эмнэлэгт тавтай морил. Танд юугаар туслах вэ?',
    MENU_BUTTONS
  );
}

// Бэлгийн картыг биетээр эсвэл онлайнаар авах эсэхийг товчоор асууна
function sendGiftCardQuestion(senderId) {
  return sendButtons(
    senderId,
    'Манай эмнэлэгт бэлгийн карт байдаг. 🎁\n\n' +
      'Та бэлгийн картыг биетээр (хэвлэмэл карт) авах уу, эсвэл онлайнаар авах уу?',
    [
      { type: 'postback', title: 'Биетээр', payload: 'GIFT_CARD_PHYSICAL' },
      { type: 'postback', title: 'Онлайнаар', payload: 'GIFT_CARD_ONLINE' },
    ]
  );
}

// Хариултын доор цэсийн товчнуудыг босоогоор харуулна.
// Текст 640 тэмдэгтээс урт бол эхлээд текстээ, дараа нь богино цэсээ илгээнэ.
async function sendTextWithMenu(senderId, text) {
  if (text && text.length <= BUTTON_TEXT_MAX) {
    return sendButtons(senderId, text, MENU_BUTTONS);
  }
  await sendText(senderId, text);
  return sendButtons(senderId, 'Өөр юугаар туслах вэ?', MENU_BUTTONS);
}

// 1 цаг чимээгүй байсны дараах сануулга — доор нь Page-ийг дагах товч
// (web_url) хавсаргана. АНХААРУУЛГА: энэ товч Page-ийг browser/webview-д
// нээдэг, тухайн хэрэглэгч дотор нь өөрөө "Follow" дарна — Facebook-ийн
// зарим page дээр харагддаг native "Follow" карт шиг нэг товшилтоор
// дагагддаггүй (тэр функцийг Send API-аар удирдах боломжгүй).
function sendReengageMessage(senderId) {
  return callSendAPI({
    recipient: { id: senderId },
    message: {
      attachment: {
        type: 'template',
        payload: {
          template_type: 'button',
          text: REENGAGE_MESSAGE,
          buttons: [
            {
              type: 'web_url',
              url: PAGE_URL,
              title: 'Page-ийг дагах',
              webview_height_ratio: 'compact',
            },
          ],
        },
      },
      quick_replies: MENU_QUICK_REPLIES,
    },
  });
}

function sendText(senderId, text) {
  return callSendAPI({
    recipient: { id: senderId },
    message: { text },
  });
}

function sendImage(senderId, imageUrl) {
  return callSendAPI({
    recipient: { id: senderId },
    message: {
      attachment: {
        type: 'image',
        payload: { url: imageUrl, is_reusable: true },
      },
    },
  });
}

// "Бичиж байна..." гэсэн indicator харуулах (AI бодох хооронд)
function sendTypingOn(senderId) {
  return callSendAPI({
    recipient: { id: senderId },
    sender_action: 'typing_on',
  });
}

// Ажилтантай холбогдох хүсэлтийг лог руу бичих.
// (И-мэйл мэдэгдэл хийхгүй болсон тул зөвхөн Render-ийн лог дээр үлдээнэ.
//  Мэдэгдэл авахыг хүсвэл Meta Business Suite апп дээрээ notification асаана уу.)
async function notifyHumanRequest() {
  const when = new Date().toLocaleString('mn-MN', { timeZone: 'Asia/Ulaanbaatar' });
  console.log(`Ажилтантай холбогдох хүсэлт — цаг: ${when}`);
}

// ---------------------------------------------------------------------------
// 5. SEND API WRAPPER
// ---------------------------------------------------------------------------
async function callSendAPI(payload) {
  // Ботын мессежийг echo дээр танихын тулд metadata хавсаргана
  if (payload.message) payload.message.metadata = BOT_MESSAGE_METADATA;
  try {
    await axios.post(
      `https://graph.facebook.com/${GRAPH_API_VERSION}/me/messages`,
      payload,
      { params: { access_token: PAGE_ACCESS_TOKEN } }
    );
  } catch (err) {
    console.error('Send API error:', err.response ? err.response.data : err.message);
  }
}

// ---------------------------------------------------------------------------
// 5b. COMMENT HANDLING (Facebook feed comments -> auto reply + private message)
// ---------------------------------------------------------------------------
function handleNewComment(value) {
  const commentId = value.comment_id;
  const text = (value.message || '').toLowerCase();

  if (!commentId || isDuplicateComment(commentId)) return;

  // МААШ ЧУХАЛ: Page-ийн ӨӨРИЙН комментыг (манай ботын хариу оролцуулаад) огт бүү боловсрол.
  // Үгүй бол бот өөрийн хариу коммент дээрээ дахин үйлдэл хийж хязгааргүй давталтад орно.
  if (value.from && value.from.id === PAGE_ID) {
    console.log('Ignored: comment from our own Page, id =', commentId);
    return;
  }

  const matched = COMMENT_KEYWORDS.some((k) => text.includes(k));
  if (!matched) return;

  console.log('Matched comment:', commentId);

  // Komментод нийтийн хариу бичих (private_replies нь Advanced Access шаарддаг тул
  // одоогоор зөвхөн нийтийн хариулт ашиглана — энэ нь хэрэглэгчийг Messenger руу чиглүүлнэ,
  // тэгээд манай ердийн messages webhook үргэлжлүүлж хариулна).
  //
  // ЗАСВАР v2: Зүгээр нэрийг текст болгон бичих нь бодит "tag" болохгүй тул notification
  // явуулдаггүй нь тогтоогдсон (зөвхөн profile-руу шилждэг цэнхэр mention л notify хийдэг).
  // Иймд Facebook-ийн "@[user-id]" mention синтаксыг ашиглаж, коммент бичигчийн PSID/ID-г
  // шууд tag болгож оруулна. Хэрэв ID байхгүй бол хуучин нэр-текст хувилбар руу буцна.
  const commenterId = value.from && value.from.id ? value.from.id : null;
  const commenterName = value.from && value.from.name ? value.from.name : '';
  const mentionOrName = commenterId
    ? `@[${commenterId}] `
    : commenterName
    ? `${commenterName} `
    : '';

  callGraphAPI(`/${commentId}/comments`, {
    message: `${mentionOrName}Сайн байна уу! Манай чатны автомат хариулагчаас дэлгэрэнгүй мэдээлэл аваарай 😊`,
  });

  // Коммент дээр Like дарах (ManyChat-ийн хийдэг байсан зан төлөв).
  // pages_manage_engagement эрхтэй бол шууд ажиллана — нэмэлт App Review шаардахгүй.
  callGraphAPI(`/${commentId}/likes`, {});

  // Хэрэглэгчийн Messenger рүү шууд private reply илгээх (ManyChat-д байсан "chat руу бичих" функц).
  // ЭНЭ НЬ pages_messaging permission-ий Advanced Access шаарддаг. Одоогоор App Review
  // дуусаагүй тул permission error өгч болзошгүй — Render лог дотор
  // "Graph API error (/{commentId}/private_replies): ..." гэж харагдвал яг энэ шалтгаан.
  // App Review batlagdsanii daraa энэ мөр нэмэлт өөрчлөлтгүйгээр ажиллаж эхэлнэ.
  callGraphAPI(`/${commentId}/private_replies`, {
    message: `Сайн байна уу! Бадархундага Рашаан эмнэлэгт тавтай морил. 🏥\n\n🕘 ${INFO.hours}\n📞 ${INFO.phone}\n\nДоорх цэснээс сонирхсон мэдээллээ сонгоно уу:`,
  });
}

async function callGraphAPI(path, body) {
  try {
    await axios.post(`https://graph.facebook.com/${GRAPH_API_VERSION}${path}`, body, {
      params: { access_token: PAGE_ACCESS_TOKEN },
    });
  } catch (err) {
    console.error(
      `Graph API error (${path}):`,
      err.response ? JSON.stringify(err.response.data) : err.message
    );
  }
}

// ---------------------------------------------------------------------------
// 5c. MESSENGER PROFILE SETUP (Get Started товч + persistent menu)
// ---------------------------------------------------------------------------
// Graph API Explorer дээр permission асуудалтай тул, серверийн өөрийн
// PAGE_ACCESS_TOKEN-оор шууд тохируулна. Браузераасаа нэг удаа дуудахад хангалттай:
//   https://<таны-render-хаяг>/setup-profile
// Шалгахдаа:
//   https://<таны-render-хаяг>/check-profile

// Page нь манай App-ын webhook-д захиалгатай эсэх. Токен буцаахгүй.
const EXPECTED_WEBHOOK_FIELDS = ['messages', 'messaging_postbacks', 'message_echoes', 'feed'];

async function getWebhookSubscription() {
  try {
    const r = await axios.get(
      `https://graph.facebook.com/${GRAPH_API_VERSION}/${PAGE_ID}/subscribed_apps`,
      { params: { access_token: PAGE_ACCESS_TOKEN } }
    );
    if (!botAppId) await loadBotAppId();
    const ours = (r.data.data || []).find((a) => String(a.id) === botAppId);
    const fields = (ours && ours.subscribed_fields) || [];
    return {
      active: Boolean(ours),
      subscribed_fields: fields,
      missing_fields: EXPECTED_WEBHOOK_FIELDS.filter((f) => !fields.includes(f)),
    };
  } catch (err) {
    return { active: null, error: err.response ? err.response.data : err.message };
  }
}

app.get('/check-profile', requireAdmin, async (req, res) => {
  const webhook_subscription = await getWebhookSubscription();
  try {
    const r = await axios.get(
      `https://graph.facebook.com/${GRAPH_API_VERSION}/me/messenger_profile`,
      {
        params: {
          fields: 'get_started,persistent_menu,ice_breakers',
          access_token: PAGE_ACCESS_TOKEN,
        },
      }
    );
    res.json({ ...r.data, webhook_subscription });
  } catch (err) {
    res.status(500).json({
      ...(err.response ? err.response.data : { error: err.message }),
      webhook_subscription,
    });
  }
});

// Талбар бүрийг ТУСДАА илгээнэ. Нэг дуудалтаар илгээхэд Facebook нэгийг нь чимээгүй
// хаячихаад ерөнхийдөө "success" буцаадаг тул аль нь унасныг харах боломжгүй байсан.
async function setProfileField(name, body) {
  try {
    const r = await axios.post(
      `https://graph.facebook.com/${GRAPH_API_VERSION}/me/messenger_profile`,
      body,
      { params: { access_token: PAGE_ACCESS_TOKEN } }
    );
    return { field: name, ok: true, result: r.data };
  } catch (err) {
    return {
      field: name,
      ok: false,
      error: err.response ? err.response.data : err.message,
    };
  }
}

app.get('/setup-profile', requireAdmin, async (req, res) => {
  const results = [];

  results.push(
    await setProfileField('get_started', { get_started: { payload: 'GET_STARTED' } })
  );

  results.push(
    await setProfileField('ice_breakers', {
      ice_breakers: [
        {
          locale: 'default',
          call_to_actions: [
            { question: 'Үйлчилгээ, үнийн мэдээлэл', payload: 'GET_SERVICES' },
            { question: 'Хаана байрладаг вэ?', payload: 'GET_LOCATION' },
            { question: 'Ажиллах цаг хэд вэ?', payload: 'GET_HOURS' },
          ],
        },
      ],
    })
  );

  results.push(
    await setProfileField('persistent_menu', {
      persistent_menu: [
        {
          locale: 'default',
          composer_input_disabled: false,
          call_to_actions: [
            { type: 'postback', title: 'Үндсэн цэс', payload: 'GET_STARTED' },
            { type: 'postback', title: 'Хаяг, байршил', payload: 'GET_LOCATION' },
            { type: 'postback', title: 'Ажиллах цаг', payload: 'GET_HOURS' },
          ],
        },
      ],
    })
  );

  res.json({ results });
});

// Claude AI холболтыг шалгах оношилгооны хаяг: /test-ai
// Ice Breakers-ийг устгах: /remove-icebreakers
// ЯАГААД: Meta-гийн эрэмбээр API-аар тохируулсан ice_breakers нь Get Started
// товчийг ДАРНА. Хэрэв Get Started товчийг харуулахыг хүсвэл ice_breakers-ийг
// устгана. Дараа нь буцааж сэргээхийг хүсвэл /setup-profile дуудна.
app.get('/remove-icebreakers', requireAdmin, async (req, res) => {
  try {
    const r = await axios.delete(
      `https://graph.facebook.com/${GRAPH_API_VERSION}/me/messenger_profile`,
      {
        params: { access_token: PAGE_ACCESS_TOKEN },
        data: { fields: ['ice_breakers'] },
      }
    );
    res.json({
      ok: true,
      result: r.data,
      note: 'ice_breakers устлаа. Одоо Get Started товч гарч ирэх ёстой. Шалгахдаа тухайн Page-тэй байгаа чатаа УСТГААД дахин нээнэ үү — эдгээр нь зөвхөн шинэ ярианд харагдана.',
    });
  } catch (err) {
    res.json({ ok: false, error: err.response ? err.response.data : err.message });
  }
});

app.get('/test-ai', requireAdmin, async (req, res) => {
  if (!ANTHROPIC_API_KEY) {
    return res.json({
      ok: false,
      reason: 'ANTHROPIC_API_KEY орчны хувьсагч Render дээр огт тохируулагдаагүй байна.',
    });
  }
  try {
    const reply = await askClaude('test-user', 'Сайн уу, туршилт.');
    res.json({ ok: true, model: CLAUDE_MODEL, reply });
  } catch (err) {
    res.json({
      ok: false,
      model: CLAUDE_MODEL,
      status: err.response ? err.response.status : null,
      error: err.response ? err.response.data : err.message,
    });
  }
});

// ---------------------------------------------------------------------------
// 6. PRIVACY POLICY PAGE
// ---------------------------------------------------------------------------
app.get('/privacy', (req, res) => {
  res.set('Content-Type', 'text/html');
  res.send(`
    <html>
      <head><meta charset="utf-8"><title>Privacy Policy</title></head>
      <body style="font-family: sans-serif; max-width: 700px; margin: 40px auto; line-height: 1.6;">
        <h1>Privacy Policy</h1>
        <p>This Messenger bot is operated to help people communicate with our Facebook Page.</p>
        <p>When you message our Page, we receive your Facebook user ID and the content of your
        messages. This information is used only to respond to your questions and provide
        customer support. We do not sell this information.</p>
        <p>Some replies are written by an AI service. To produce them, the text of your message
        and a few recent messages from the same conversation are sent to our AI provider,
        Anthropic. We do not send your name or Facebook user ID with that text. The bot runs on
        servers hosted by Render, and messages are delivered through Meta's Messenger. Please do
        not include sensitive personal or medical details in the chat; call us instead.</p>
        <p>Зарим хариултыг хиймэл оюун (AI) бичдэг. Үүний тулд таны мессежийн текст болон тухайн
        ярианы сүүлийн хэдэн мессежийг манай AI үйлчилгээ үзүүлэгч Anthropic руу илгээдэг. Таны
        нэр, Facebook ID-г хамт илгээдэггүй. Эрүүл мэндийн болон хувийн нууц мэдээллээ чатад
        бичихгүй, утсаар холбогдоно уу.</p>
        <p>You can stop this at any time by simply not messaging the Page. If you have questions
        about this policy, please contact us directly through the Page.</p>
        <p>To ask us to delete your data, follow the steps on the
        <a href="/data-deletion">data deletion page</a>.<br>
        Мэдээллээ устгуулах заавар: <a href="/data-deletion">Өгөгдөл устгуулах</a>.</p>
        <p><a href="/terms">Үйлчилгээний нөхцөл / Terms of Service</a></p>
      </body>
    </html>
  `);
});

// ---------------------------------------------------------------------------
// 6b. DATA DELETION PAGE
// Meta App > Settings > Basic > "Data deletion instructions URL"-д тавина.
// Хадгалдаг өгөгдөл өөрчлөгдвөл (chatHistory, лог, шинэ database г.м.) энэ
// хуудсыг заавал хамт шинэчилнэ.
// ---------------------------------------------------------------------------
app.get('/data-deletion', (req, res) => {
  res.set('Content-Type', 'text/html');
  res.send(`
    <!DOCTYPE html>
    <html lang="mn">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Өгөгдөл устгуулах заавар</title>
      </head>
      <body style="font-family: sans-serif; max-width: 700px; margin: 40px auto; padding: 0 16px; line-height: 1.6;">
        <h1>Өгөгдөл устгуулах заавар</h1>
        <p>Бадархундага Рашаан эмнэлгийн Messenger чаттай холбоотой мэдээллээ устгуулах хүсэлтийг
        дараах хоёр аргын аль нэгээр өгнө үү.</p>
        <ol>
          <li><strong>Утсаар:</strong> ${INFO.phone} дугаарт залгаж, чатын мэдээллээ устгуулах
          хүсэлтэй байгаагаа хэлнэ. Яриаг тань олохын тулд Facebook дээрх нэрээ хэлнэ үү.</li>
          <li><strong>Messenger-ээр:</strong> <a href="${PAGE_URL}">манай Page</a> рүү бичиж,
          «Ажилтантай холбогдох» товчийг дараад «Миний мэдээллийг устгана уу» гэж бичнэ.</li>
        </ol>
        <h2>Ямар мэдээлэл хаана хадгалагддаг вэ</h2>
        <ul>
          <li><strong>Ботын сервер (Render):</strong> бот өгөгдлийн сан ашигладаггүй. AI хариулсан
          ярианы сүүлийн 6 хүртэл мессеж, таны Facebook-ийн хэрэглэгчийн дугаар, сүүлд ирсэн
          мессеж, комментын дугаар зөвхөн серверийн түр санах ойд байна. Сервер дахин асах бүрд
          бүгд устана.</li>
          <li><strong>Серверийн лог (Render):</strong> үйл явдлын төрөл, цаг, комментын дугаар зэрэг
          техникийн бичлэг үлдэнэ. Мессежийн текст, таны нэрийг логт бичдэггүй.</li>
          <li><strong>Манай Page-ийн Messenger:</strong> таны бичсэн мессеж, бидний хариулт Facebook
          дээр, Page-ийн чатад хадгалагдана.</li>
          <li><strong>AI үйлчилгээ (Anthropic):</strong> зарим хариултыг бичихийн тулд мессежийн
          текстийг илгээдэг. Таны нэр, Facebook-ийн дугаарыг хамт илгээдэггүй.</li>
        </ul>
        <p>Дэлгэрэнгүйг <a href="/privacy">нууцлалын бодлогоос</a> үзнэ үү.</p>
        <h2 lang="en">Data deletion instructions</h2>
        <p lang="en">To have your chat data deleted, call us at ${INFO.phone} and give your Facebook
        name, or message <a href="${PAGE_URL}">our Page</a>, tap «Ажилтантай холбогдох» (talk to
        staff) and ask us to delete your data. The bot has no database: recent messages and your
        Facebook user ID are held only in server memory and are cleared whenever the server restarts.
        The conversation itself is stored in our Page's Messenger inbox on Facebook.</p>
      </body>
    </html>
  `.trim());
});

// ---------------------------------------------------------------------------
// 6c. TERMS OF SERVICE PAGE
// Meta App > Settings > Basic > "Terms of Service URL"-д тавина.
// Текстийг өөрчилбөл огноог нь хамт шинэчилнэ.
// ---------------------------------------------------------------------------
app.get('/terms', (req, res) => {
  res.set('Content-Type', 'text/html');
  res.send(`
    <!DOCTYPE html>
    <html lang="mn">
      <head>
        <meta charset="utf-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Messenger чатын үйлчилгээний нөхцөл</title>
      </head>
      <body style="font-family: sans-serif; max-width: 700px; margin: 40px auto; padding: 0 16px; line-height: 1.6;">
        <h1>Messenger чатын үйлчилгээний нөхцөл</h1>
        <p>Огноо: 2026-12-29</p>
        <p>Бадархундага Рашаан эмнэлгийн Facebook Page-ийн Messenger чатыг ашигласнаар та доорх нөхцөлийг зөвшөөрсөнд тооцно.</p>
        <h2>1. Чат юунд зориулагдсан бэ</h2>
        <p>Чат нь эмнэлгийн үйлчилгээ, өрөөний үнэ, хаяг, ажиллах цаг, төлбөрийн сонголтын талаар ерөнхий мэдээлэл өгнө. Зарим хариултыг автомат бот болон хиймэл оюун (AI) бичдэг. Хүсвэл «Ажилтантай холбогдох» товчоор ажилтантай холбогдоно.</p>
        <h2>2. Эмчийн зөвлөгөө биш</h2>
        <p>Чатын хариулт нь онош, эмчилгээ, эмийн заавар биш бөгөөд эмчийн үзлэгийг орлохгүй. Эрүүл мэндийн асуудлаараа эмчид хандана уу.</p>
        <p><strong>Яаралтай тусламж хэрэгтэй бол чатаар бүү хүлээ, 103 дугаарт залгана уу.</strong></p>
        <h2>3. Мэдээллийн үнэн зөв байдал</h2>
        <p>Бид мэдээллээ үнэн зөв байлгахыг хичээдэг ч AI-ийн хариулт алдаатай байж болно. Үнэ, цагийн хуваарь, үйлчилгээ өөрчлөгдөж болох тул ирэхээсээ өмнө лавлах утсаар баталгаажуулна уу. Чатаар бичсэн нь цаг захиалга баталгаажсан гэсэн үг биш.</p>
        <h2>4. Хэрэглэгчийн анхаарах зүйл</h2>
        <ul>
          <li>Эрүүл мэндийн болон бусад хувийн нууц мэдээллээ чатад бичихгүй байх. Ийм зүйлийг утсаар эсвэл биечлэн ярина уу.</li>
          <li>Бусдын хувийн мэдээллийг зөвшөөрөлгүй бичихгүй байх.</li>
          <li>Доромжилсон, хууль бус агуулга болон спам илгээхгүй байх.</li>
        </ul>
        <h2>5. Хувийн мэдээлэл</h2>
        <p>Мэдээллийг хэрхэн ашигладгийг <a href="/privacy">нууцлалын бодлогоос</a>, устгуулах аргыг <a href="/data-deletion">өгөгдөл устгуулах заавраас</a> үзнэ үү. Messenger-ийг ашиглахад Meta-гийн нөхцөл мөн үйлчилнэ.</p>
        <h2>6. Үйлчилгээ тасалдах, өөрчлөгдөх</h2>
        <p>Техникийн шалтгаанаар чат түр ажиллахгүй байж болно. Энэ нөхцөлийг шинэчилбэл энэ хуудсанд нийтэлж, огноог нь өөрчилнө.</p>
        <h2>7. Холбоо барих</h2>
        <p>Асуулт, гомдлоо эмнэлгийн лавлах утсаар (${INFO.phone}) эсвэл <a href="${PAGE_URL}">манай Page</a>-ээр илгээнэ үү.</p>
        <h2 lang="en">Summary in English</h2>
        <p lang="en">This Messenger chat gives general information about Badarkhundaga Rashaan Hospital. Some replies are automated or written by AI and may contain mistakes. The chat does not provide medical advice, diagnosis or treatment, and it does not confirm appointments. In an emergency in Mongolia, call 103. Please do not send sensitive health or personal details in the chat. Our <a href="/privacy">privacy policy</a> and <a href="/data-deletion">data deletion page</a> explain how we handle your data. By using the chat, you accept these terms.</p>
      </body>
    </html>
  `.trim());
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Bot server running on port ${PORT}`);
  if (!APP_SECRET) console.warn('АНХААР: APP_SECRET байхгүй — webhook-ийн гарын үсэг шалгагдахгүй.');
  if (!ADMIN_PASSWORD) console.warn('АНХААР: ADMIN_PASSWORD байхгүй — удирдлагын хаягууд хаалттай.');
  startSelfPing();
  loadBotAppId();
});

// ---------------------------------------------------------------------------
// Серверийг унтуулахгүй байлгах (self-ping)
// ЯАГААД: Render-ийн үнэгүй сервер 15 минут хүсэлт ирэхгүй бол унтдаг. GitHub-ийн
// "5 минут тутам" keep-alive бодит байдалд 2–10 цаг тутамд л ажилладаг байсан.
// Тиймээс сервер өөрөө 10 минут тутам өөрийн нийтийн хаяг руу хүсэлт илгээнэ.
// RENDER_EXTERNAL_URL-ийг Render автоматаар өгдөг; локал дээр байхгүй тул ажиллахгүй.
// ---------------------------------------------------------------------------
const SELF_PING_INTERVAL_MS = 10 * 60 * 1000;

function startSelfPing() {
  const selfUrl = process.env.RENDER_EXTERNAL_URL;
  if (!selfUrl) {
    console.log('Self-ping: RENDER_EXTERNAL_URL байхгүй тул идэвхгүй.');
    return;
  }
  setInterval(() => {
    axios
      .get(`${selfUrl}/`, { timeout: 30000 })
      .catch((err) => console.log('Self-ping алдаа:', err.message));
  }, SELF_PING_INTERVAL_MS);
  console.log(`Self-ping идэвхтэй: ${selfUrl}/ (10 минут тутам)`);
}
