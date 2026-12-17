const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const STORAGE_ROOT = path.join(__dirname, '..', '.private-storage');
const PROJECTS_PATH = path.join(STORAGE_ROOT, 'projects.json');
const IMAGES_DIR = path.join(STORAGE_ROOT, 'project-images');
const MAX_IMAGE_BYTES = 2 * 1024 * 1024; // 2 MB

const DEFAULT_PROJECTS = [
  {
    id: 'buddy-ai',
    title: 'Buddy AI',
    shortDescription: 'An AI-powered voice assistant supporting multiple AI providers, voice conversations, and task assistance.',
    detailedDescription: 'Built the FastAPI backend with multi-provider LLM routing, Neon PostgreSQL persistence, and the Next.js/React frontend.',
    imageUrl: '',
    technologies: ['Python', 'FastAPI', 'Next.js', 'React', 'Tailwind CSS', 'PostgreSQL', 'Neon', 'Groq'],
    liveUrl: 'https://buddy-ai-kohl.vercel.app/',
    githubUrl: 'https://github.com/prithickroshan/Buddy-ai',
    youtubeUrl: '',
    backendUrl: 'https://buddy-ai-ek7v.onrender.com',
    category: 'Full-Stack AI',
    featured: true,
    status: 'published',
    displayOrder: 1,
    updatedAt: '2026-12-17T00:00:00.000Z'
  },
  {
    id: 'hirelens-ai',
    title: 'HireLens AI',
    shortDescription: 'A recruitment assessment platform featuring resume screening, automated candidate evaluation, technical assessments, and proctoring.',
    detailedDescription: 'Developed the FastAPI services, LangChain/Groq evaluation workflows, MediaPipe proctoring integration, and Next.js interface.',
    imageUrl: '',
    technologies: ['Python', 'FastAPI', 'Next.js', 'React', 'PostgreSQL', 'Groq', 'LangChain', 'MediaPipe'],
    liveUrl: 'https://hirelensai-seven.vercel.app/',
    githubUrl: 'https://github.com/prithickroshan/hirelensai',
    youtubeUrl: '',
    backendUrl: 'https://hirelensai-tvob.onrender.com',
    category: 'AI Platform',
    featured: true,
    status: 'published',
    displayOrder: 2,
    updatedAt: '2026-12-17T00:00:00.000Z'
  },
  {
    id: 'madhu-mitha',
    title: 'Madhu Mitha',
    shortDescription: 'A full-stack dietitian consultation and appointment booking platform with authentication, scheduling, user/admin dashboards, and payments.',
    detailedDescription: 'Built the React client application, FastAPI REST endpoints, PostgreSQL schema, role-based dashboards, and payment integration.',
    imageUrl: '',
    technologies: ['React', 'JavaScript', 'FastAPI', 'Python', 'PostgreSQL', 'REST APIs'],
    liveUrl: 'https://dietician-mathumitha.vercel.app/',
    githubUrl: 'https://github.com/prithickroshan/mathumitha',
    youtubeUrl: '',
    backendUrl: 'https://mathumitha-k8td.onrender.com',
    category: 'Client Project',
    featured: false,
    status: 'published',
    displayOrder: 3,
    updatedAt: '2026-12-17T00:00:00.000Z'
  },
  {
    id: 'rag-pdf-chatbot',
    title: 'RAG PDF Chatbot',
    shortDescription: 'A retrieval-augmented generation chatbot for querying PDF documents with multi-turn conversational context.',
    detailedDescription: 'Implemented document ingestion, chunking, ChromaDB vector indexing, and Groq-backed retrieval with a Streamlit interface.',
    imageUrl: '',
    technologies: ['Python', 'LangChain', 'ChromaDB', 'Groq API', 'Streamlit'],
    liveUrl: '',
    githubUrl: 'https://github.com/prithickroshan/Rag-project',
    youtubeUrl: '',
    backendUrl: '',
    category: 'RAG Pipeline',
    featured: false,
    status: 'published',
    displayOrder: 4,
    updatedAt: '2026-12-17T00:00:00.000Z'
  },
  {
    id: 'pytorch-projects',
    title: 'PyTorch Projects',
    shortDescription: 'A collection of deep learning utilities and PyTorch experiments documented in Jupyter Notebooks.',
    detailedDescription: 'Structured notebook workflows and helper routines for deep learning experimentation and model training exercises.',
    imageUrl: '',
    technologies: ['Python', 'PyTorch', 'Jupyter Notebook'],
    liveUrl: '',
    githubUrl: 'https://github.com/prithickroshan/pytorch-project',
    youtubeUrl: '',
    backendUrl: '',
    category: 'Deep Learning',
    featured: false,
    status: 'published',
    displayOrder: 5,
    updatedAt: '2026-12-17T00:00:00.000Z'
  },
  {
    id: 'nutrlife',
    title: 'Nutrlife',
    shortDescription: 'A Python and Django web application repository with project documentation and server routing.',
    detailedDescription: 'Configured the Django project structure, URL routing, ASGI/WSGI entry points, and supporting documentation.',
    imageUrl: '',
    technologies: ['Python', 'Django'],
    liveUrl: '',
    githubUrl: 'https://github.com/prithickroshan/Nutrlife',
    youtubeUrl: '',
    backendUrl: '',
    category: 'Web Backend',
    featured: false,
    status: 'published',
    displayOrder: 6,
    updatedAt: '2026-12-17T00:00:00.000Z'
  }
];

function isValidOptionalUrl(val, allowRelativeApi = false) {
  if (!val || String(val).trim() === '') return true;
  const s = String(val).trim();
  if (allowRelativeApi && s.startsWith('/api/projects/image/')) return true;
  try {
    const u = new URL(s);
    return u.protocol === 'http:' || u.protocol === 'https:';
  } catch {
    return false;
  }
}

function normalizeTechnologies(input) {
  if (Array.isArray(input)) {
    return input.map((t) => String(t).trim()).filter(Boolean).slice(0, 20);
  }
  if (typeof input === 'string') {
    return input.split(',').map((t) => t.trim()).filter(Boolean).slice(0, 20);
  }
  return [];
}

function validateAndBuildProject(payload, existing = null) {
  const title = String(payload.title || '').trim();
  if (!title || title.length > 120) {
    return { error: 'Project title is required (max 120 characters).' };
  }
  const shortDescription = String(payload.shortDescription || '').trim().slice(0, 500);
  if (!shortDescription) {
    return { error: 'Short description is required.' };
  }
  const detailedDescription = String(payload.detailedDescription || '').trim().slice(0, 1200);
  const category = String(payload.category || 'Project').trim().slice(0, 60);

  for (const [label, val, allowRel] of [
    ['Live Demo URL', payload.liveUrl, false],
    ['GitHub Repository URL', payload.githubUrl, false],
    ['YouTube Demo URL', payload.youtubeUrl, false],
    ['Backend API URL', payload.backendUrl, false],
    ['Project Image URL', payload.imageUrl, true]
  ]) {
    if (!isValidOptionalUrl(val, allowRel)) {
      return { error: `${label} must be a valid http(s) URL.` };
    }
  }

  const status = payload.status === 'draft' ? 'draft' : 'published';
  const featured = Boolean(payload.featured);
  const orderNum = Number(payload.displayOrder);
  const displayOrder = Number.isFinite(orderNum) && orderNum >= 1 ? Math.floor(orderNum) : (existing ? existing.displayOrder : 99);

  return {
    project: {
      id: existing ? existing.id : `proj_${Date.now()}_${crypto.randomBytes(4).toString('hex')}`,
      title,
      shortDescription,
      detailedDescription,
      imageUrl: String(payload.imageUrl || '').trim(),
      technologies: normalizeTechnologies(payload.technologies),
      liveUrl: String(payload.liveUrl || '').trim(),
      githubUrl: String(payload.githubUrl || '').trim(),
      youtubeUrl: String(payload.youtubeUrl || '').trim(),
      backendUrl: String(payload.backendUrl || '').trim(),
      category: category || 'Project',
      featured,
      status,
      displayOrder,
      updatedAt: new Date().toISOString()
    }
  };
}

function validateImageBuffer(buffer, mimeType) {
  if (!buffer || !Buffer.isBuffer(buffer) || buffer.length === 0) {
    return { error: 'Image file is empty.' };
  }
  if (buffer.length > MAX_IMAGE_BYTES) {
    return { error: 'Image exceeds maximum allowed size of 2 MB.' };
  }
  const allowed = {
    'image/png': 'png',
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/webp': 'webp'
  };
  const ext = allowed[String(mimeType || '').toLowerCase()];
  if (!ext) {
    return { error: 'Only PNG, JPEG, and WebP images are supported.' };
  }
  // Check magic bytes
  const isPng = buffer.subarray(0, 4).equals(Buffer.from([0x89, 0x50, 0x4E, 0x47]));
  const isJpg = buffer[0] === 0xFF && buffer[1] === 0xD8 && buffer[2] === 0xFF;
  const isWebp = buffer.subarray(0, 4).toString('ascii') === 'RIFF' && buffer.subarray(8, 12).toString('ascii') === 'WEBP';
  if ((ext === 'png' && !isPng) || (ext === 'jpg' && !isJpg) || (ext === 'webp' && !isWebp)) {
    return { error: 'Invalid image file signature.' };
  }
  return { ext, contentType: ext === 'jpg' ? 'image/jpeg' : `image/${ext}` };
}

function sortProjects(list) {
  return [...list].sort((a, b) => (a.displayOrder - b.displayOrder) || a.title.localeCompare(b.title));
}

function ensureStorage() {
  if (!fs.existsSync(IMAGES_DIR)) {
    fs.mkdirSync(IMAGES_DIR, { recursive: true });
  }
  if (!fs.existsSync(PROJECTS_PATH)) {
    fs.writeFileSync(PROJECTS_PATH, JSON.stringify(DEFAULT_PROJECTS, null, 2), 'utf8');
  }
}

function readProjects() {
  ensureStorage();
  return sortProjects(JSON.parse(fs.readFileSync(PROJECTS_PATH, 'utf8')));
}

function writeProjects(list) {
  ensureStorage();
  fs.writeFileSync(PROJECTS_PATH, JSON.stringify(sortProjects(list), null, 2), 'utf8');
}

function getPublishedProjects() {
  return readProjects().filter((p) => p.status === 'published');
}

function saveImageLocal(buffer, ext, contentType) {
  ensureStorage();
  const id = `img_${Date.now()}_${crypto.randomBytes(5).toString('hex')}.${ext}`;
  fs.writeFileSync(path.join(IMAGES_DIR, id), buffer);
  fs.writeFileSync(path.join(IMAGES_DIR, `${id}.meta.json`), JSON.stringify({ contentType }));
  return `/api/projects/image/${id}`;
}

function getImageLocal(id) {
  const safeId = path.basename(String(id || ''));
  const filePath = path.join(IMAGES_DIR, safeId);
  const metaPath = path.join(IMAGES_DIR, `${safeId}.meta.json`);
  if (!fs.existsSync(filePath)) return null;
  let contentType = 'image/png';
  if (fs.existsSync(metaPath)) {
    try { contentType = JSON.parse(fs.readFileSync(metaPath, 'utf8')).contentType || contentType; } catch {}
  }
  return { buffer: fs.readFileSync(filePath), contentType };
}

module.exports = {
  DEFAULT_PROJECTS,
  MAX_IMAGE_BYTES,
  validateAndBuildProject,
  validateImageBuffer,
  sortProjects,
  readProjects,
  writeProjects,
  getPublishedProjects,
  saveImageLocal,
  getImageLocal
};
