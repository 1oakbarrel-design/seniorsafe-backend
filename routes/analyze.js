const express = require('express');
const rateLimit = require('express-rate-limit');
const { v4: uuidv4 } = require('uuid');
const fetch = require('node-fetch');
const { requireAuth } = require('../middleware/auth');
const { userQ, scanQ } = require('../utils/database');
const router = express.Router();
const limiter = rateLimit({ windowMs: 60000, max: 20 });
const FREE_SCANS = parseInt(process.env.FREE_SCANS_PER_MONTH || '5', 10);

function buildMedPrompt(emergency) {
  const ctx = emergency && (emergency.conditions || emergency.medications || emergency.allergies)
    ? `\n\nPATIENT CONTEXT (use this to personalize warnings):\n- Conditions: ${emergency.conditions || 'unknown'}\n- Current medications: ${emergency.medications || 'unknown'}\n- Allergies: ${emergency.allergies || 'unknown'}\n- Blood type: ${emergency.bloodType || 'unknown'}`
    : '';
  return `You are a senior healthcare expert and clinical pharmacist. Analyze this medication label for safety risks specific to elderly patients.${ctx}

Return ONLY valid JSON with this exact structure:
{
  "product_name": "Medication name",
  "product_type": "medication",
  "safety_score": 75,
  "overall_risk": "Low risk",
  "summary": "2-3 sentence plain English summary for a senior patient.",
  "warnings": ["warning1", "warning2"],
  "warning_message": "",
  "ingredients": [
    { "name": "Ingredient/drug name", "severity": "safe", "category": "ACTIVE INGREDIENT", "description": "Plain English note." }
  ]
}

Senior-specific rules:
- Flag sedating antihistamines, benzodiazepines, opioids (fall risk)
- Flag anticholinergic drugs (confusion, urinary retention in elderly)
- Flag NSAIDs (kidney risk, GI bleeding in elderly)
- Flag blood thinners, warfarin interactions
- Flag QT-prolonging drugs
- Flag medications requiring renal dose adjustment
- If patient context provided, flag known interactions with their medications/conditions
- safety_score: 0-100 (100=perfectly safe for seniors)
- overall_risk: EXACTLY "High risk", "Medium risk", or "Low risk"
- severity: EXACTLY "danger", "caution", "safe", or "info"
- warning_message: 1-sentence urgent message if overall_risk is High risk, otherwise empty string
- Return ONLY the JSON object. No markdown. No extra text.`;
}

function buildFoodPrompt(emergency) {
  const ctx = emergency && (emergency.conditions || emergency.medications || emergency.allergies)
    ? `\n\nPATIENT CONTEXT:\n- Conditions: ${emergency.conditions || 'unknown'}\n- Medications: ${emergency.medications || 'unknown'}\n- Allergies: ${emergency.allergies || 'unknown'}`
    : '';
  return `You are a senior nutrition expert and registered dietitian. Analyze these food ingredients for health risks specific to elderly adults.${ctx}

Return ONLY valid JSON with this exact structure:
{
  "product_name": "Food name",
  "product_type": "food",
  "safety_score": 80,
  "overall_risk": "Low risk",
  "summary": "2-3 sentence plain English summary.",
  "warnings": ["warning1"],
  "warning_message": "",
  "ingredients": [
    { "name": "Ingredient", "severity": "safe", "category": "NUTRIENT", "description": "Plain English note." }
  ]
}

Senior-specific rules:
- Flag high sodium (>400mg/serving) — hypertension, heart failure risk
- Flag high sugar/refined carbs — diabetes risk
- Flag saturated/trans fats — cardiovascular risk
- Flag vitamin K sources (spinach, kale, etc.) — warfarin interaction
- Flag grapefruit — interacts with many medications
- Flag artificial sweeteners in excess
- Flag allergens: peanuts, tree nuts, shellfish, gluten, dairy, soy, eggs
- If patient has conditions/medications listed, check for specific interactions
- safety_score: 0-100
- overall_risk: EXACTLY "High risk", "Medium risk", or "Low risk"
- severity: EXACTLY "danger", "caution", "safe", or "info"
- warning_message: urgent message if High risk, otherwise empty string
- Return ONLY the JSON object. No markdown. No extra text.`;
}

router.post('/', limiter, requireAuth, async (req, res) => {
  try {
    const { image_base64, mime_type, scan_type, emergency_info } = req.body;
    if (!image_base64) return res.status(400).json({ error: 'image_base64 required' });
    if (typeof image_base64 !== 'string' || image_base64.length < 100) return res.status(400).json({ error: 'Invalid image data' });
    const ALLOWED = ['image/jpeg','image/jpg','image/png','image/webp'];
    const safeMime = ALLOWED.includes(mime_type) ? mime_type : 'image/jpeg';
    if (Buffer.byteLength(image_base64, 'base64') > 8 * 1024 * 1024) return res.status(400).json({ error: 'Image too large. Max 8MB.' });

    const scanType = scan_type === 'food' ? 'food' : 'medication';
    const user = userQ.byId.get(req.user.id);

    if (!user.is_pro) {
      const { count } = scanQ.monthCount.get(req.user.id);
      if (count >= FREE_SCANS) {
        return res.status(403).json({ error: `Monthly limit of ${FREE_SCANS} free checks reached. Upgrade to Pro for unlimited checks.`, code: 'SCAN_LIMIT_REACHED' });
      }
    }

    const safeEmergency = emergency_info && typeof emergency_info === 'object' ? {
      conditions: String(emergency_info.conditions || '').substring(0, 500),
      medications: String(emergency_info.medications || '').substring(0, 500),
      allergies: String(emergency_info.allergies || '').substring(0, 300),
      bloodType: String(emergency_info.bloodType || '').substring(0, 10),
    } : null;

    const prompt = scanType === 'food' ? buildFoodPrompt(safeEmergency) : buildMedPrompt(safeEmergency);

    const aiRes = await fetch('https://api.anthropic.com/v1/messages', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-api-key': process.env.ANTHROPIC_API_KEY, 'anthropic-version': '2023-06-01' },
      body: JSON.stringify({
        model: 'claude-haiku-4-5-20251001',
        max_tokens: 1200,
        messages: [{ role: 'user', content: [
          { type: 'image', source: { type: 'base64', media_type: safeMime, data: image_base64 } },
          { type: 'text', text: prompt }
        ]}]
      })
    });

    if (!aiRes.ok) { const e = await aiRes.text(); console.error('AI error:', e); throw new Error('AI unavailable'); }
    const aiData = await aiRes.json();
    const raw = (aiData.content || []).map(b => b.text || '').join('').replace(/```json|```/g, '').trim();

    let parsed;
    try { parsed = JSON.parse(raw); }
    catch(e) { return res.status(422).json({ error: 'Could not read this label. Try a clearer photo with good lighting.' }); }

    const harmful = (parsed.ingredients || []).filter(i => i.severity === 'danger' || i.severity === 'caution');
    const scanId = uuidv4();
    scanQ.create.run(
      scanId, req.user.id, scanType,
      String(parsed.product_name || '').substring(0, 200) || null,
      String(parsed.product_type || '').substring(0, 100) || null,
      Math.max(0, Math.min(100, parseInt(parsed.safety_score) || 70)),
      parsed.overall_risk || 'Low risk',
      harmful.length,
      JSON.stringify(parsed)
    );

    const remaining = user.is_pro ? null : Math.max(0, FREE_SCANS - (scanQ.monthCount.get(req.user.id).count));
    res.json({ result: parsed, is_pro: !!user.is_pro, scans_remaining: remaining });
  } catch(e) {
    console.error('Analyze:', e.message);
    res.status(500).json({ error: 'Analysis failed. Please try again.' });
  }
});

router.get('/stats', requireAuth, (req, res) => {
  try {
    const user = userQ.byId.get(req.user.id);
    if (user.is_pro) return res.json({ is_pro: true, scans_remaining: null, plan: user.plan });
    const { count } = scanQ.monthCount.get(req.user.id);
    res.json({ is_pro: false, scans_remaining: Math.max(0, FREE_SCANS - count), scans_used: count, plan: 'free' });
  } catch(e) { res.status(500).json({ error: 'Failed' }); }
});

router.get('/history', requireAuth, (req, res) => {
  try {
    const scans = scanQ.recent.all(req.user.id);
    res.json({ scans });
  } catch(e) { res.status(500).json({ error: 'Failed' }); }
});

module.exports = router;
