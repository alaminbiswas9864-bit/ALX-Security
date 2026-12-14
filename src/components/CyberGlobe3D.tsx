import React, {useEffect, useRef, useState} from 'react';
import * as THREE from 'three';
import {RoomEnvironment} from 'three/addons/environments/RoomEnvironment.js';
import {
  Cloud,
  Cpu,
  Eye,
  EyeOff,
  Globe,
  Pause,
  Play,
  RotateCcw,
  Shield,
} from 'lucide-react';

export type VizMode = 'globe' | 'neural' | 'zerotrust' | 'attackchain';

interface HubCoordinate {
  name: string;
  lat: number;
  lon: number;
  color: number;
  heat: number;
}

const SOC_HUBS: HubCoordinate[] = [
  {name: 'New York', lat: 40.71, lon: -74.0, color: 0x00e5ff, heat: 0.9},
  {name: 'London', lat: 51.5, lon: -0.12, color: 0x00ff88, heat: 0.78},
  {name: 'Frankfurt', lat: 50.11, lon: 8.68, color: 0x00e5ff, heat: 0.85},
  {name: 'Singapore', lat: 1.35, lon: 103.82, color: 0x00ff88, heat: 0.92},
  {name: 'Tokyo', lat: 35.67, lon: 139.65, color: 0x00e5ff, heat: 0.82},
  {name: 'Sydney', lat: -33.86, lon: 151.2, color: 0x7c3aed, heat: 0.65},
  {name: 'Sao Paulo', lat: -23.55, lon: -46.63, color: 0x7c3aed, heat: 0.72},
  {name: 'Dubai', lat: 25.2, lon: 55.27, color: 0xf59e0b, heat: 0.8},
  {name: 'San Francisco', lat: 37.77, lon: -122.41, color: 0x00e5ff, heat: 0.95},
];

const ARC_PAIRS: Array<[number, number, boolean]> = [
  [0, 1, false],
  [1, 2, false],
  [2, 3, true],
  [3, 4, false],
  [4, 8, false],
  [8, 0, false],
  [0, 6, true],
  [2, 7, false],
  [7, 3, true],
  [3, 5, false],
  [8, 4, true],
];

const VIZ_MODES: Array<{id: VizMode; label: string; spec: string}> = [
  {id: 'globe', label: 'Global Map', spec: '3D Threat Heatmap · 9 Global SOC Nodes'},
  {id: 'neural', label: 'AI Neural', spec: '4-Layer AI Inference Defense Topology'},
  {id: 'zerotrust', label: 'Zero Trust', spec: 'Cloud Micro-Segmentation & mTLS Mesh'},
  {id: 'attackchain', label: 'Shield Matrix', spec: 'Defense-in-Depth Attack Chain Interception'},
];

const _vecA = new THREE.Vector3();
const _vecB = new THREE.Vector3();
const _tmpPos = new THREE.Vector3();
const _tmpQuat = new THREE.Quaternion();
const _tmpScale = new THREE.Vector3(1, 1, 1);
const _tmpMat = new THREE.Matrix4();
const _upVec = new THREE.Vector3(0, 1, 0);

function latLonToVector3(lat: number, lon: number, radius: number, out: THREE.Vector3): THREE.Vector3 {
  const phi = (90 - lat) * (Math.PI / 180);
  const theta = (lon + 180) * (Math.PI / 180);
  out.set(
    -radius * Math.sin(phi) * Math.cos(theta),
    radius * Math.cos(phi),
    radius * Math.sin(phi) * Math.sin(theta),
  );
  return out;
}

function createProceduralEarthTexture(anisotropy: number): THREE.CanvasTexture {
  const canvas = document.createElement('canvas');
  canvas.width = 1024;
  canvas.height = 512;
  const ctx = canvas.getContext('2d')!;

  const grad = ctx.createLinearGradient(0, 0, 0, canvas.height);
  grad.addColorStop(0, '#091124');
  grad.addColorStop(0.5, '#070E1D');
  grad.addColorStop(1, '#091124');
  ctx.fillStyle = grad;
  ctx.fillRect(0, 0, canvas.width, canvas.height);

  ctx.strokeStyle = 'rgba(0, 229, 255, 0.14)';
  ctx.lineWidth = 1;
  for (let x = 0; x <= canvas.width; x += 64) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, canvas.height);
    ctx.stroke();
  }
  for (let y = 0; y <= canvas.height; y += 42.66) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(canvas.width, y);
    ctx.stroke();
  }

  const landmasses: Array<Array<[number, number]>> = [
    [[110, 110], [210, 85], [300, 110], [290, 180], [240, 220], [185, 225], [140, 180]],
    [[250, 255], [315, 265], [345, 325], [310, 420], [275, 445], [255, 350]],
    [[470, 95], [560, 85], [585, 145], [535, 175], [475, 165]],
    [[465, 195], [565, 195], [605, 260], [565, 385], [515, 405], [485, 305], [450, 245]],
    [[585, 90], [790, 95], [845, 155], [800, 235], [715, 255], [620, 220], [585, 160]],
    [[795, 320], [885, 315], [905, 385], [835, 405], [790, 365]],
  ];

  ctx.fillStyle = 'rgba(20, 42, 74, 0.85)';
  ctx.strokeStyle = 'rgba(0, 229, 255, 0.42)';
  ctx.lineWidth = 1.5;

  for (const poly of landmasses) {
    ctx.beginPath();
    poly.forEach(([px, py], i) => {
      if (i === 0) ctx.moveTo(px, py);
      else ctx.lineTo(px, py);
    });
    ctx.closePath();
    ctx.fill();
    ctx.stroke();
  }

  // Threat heatmap radial accents over high-traffic regions
  const heatSpots: Array<[number, number, number, string]> = [
    [220, 150, 48, 'rgba(0, 229, 255, 0.24)'],
    [525, 130, 44, 'rgba(255, 59, 59, 0.26)'],
    [740, 190, 52, 'rgba(245, 158, 11, 0.24)'],
    [640, 210, 38, 'rgba(0, 255, 136, 0.2)'],
  ];
  for (const [hx, hy, hr, col] of heatSpots) {
    const rad = ctx.createRadialGradient(hx, hy, 2, hx, hy, hr);
    rad.addColorStop(0, col);
    rad.addColorStop(1, 'rgba(0, 0, 0, 0)');
    ctx.fillStyle = rad;
    ctx.beginPath();
    ctx.arc(hx, hy, hr, 0, Math.PI * 2);
    ctx.fill();
  }

  ctx.fillStyle = 'rgba(0, 255, 136, 0.55)';
  for (let i = 0; i < 220; i++) {
    const px = ((i * 73) % 940) + 42;
    const py = ((i * 137) % 380) + 66;
    ctx.fillRect(px, py, 2, 2);
  }

  const texture = new THREE.CanvasTexture(canvas);
  texture.colorSpace = THREE.SRGBColorSpace;
  texture.anisotropy = anisotropy;
  return texture;
}

interface CyberGlobe3DProps {
  initialMode?: VizMode;
  compactHeight?: boolean;
}

export const CyberGlobe3D: React.FC<CyberGlobe3DProps> = ({
  initialMode = 'globe',
  compactHeight = false,
}) => {
  const mountRef = useRef<HTMLDivElement | null>(null);
  const [vizMode, setVizMode] = useState<VizMode>(initialMode);
  const [paused, setPaused] = useState(false);
  const [shieldVisible, setShieldVisible] = useState(true);
  const [dockOpen, setDockOpen] = useState(true);
  const [webglUnavailable, setWebglUnavailable] = useState(false);

  const modeRef = useRef<VizMode>(vizMode);
  const pausedRef = useRef(paused);
  const shieldVisibleRef = useRef(shieldVisible);
  const resetSignalRef = useRef(0);

  modeRef.current = vizMode;
  pausedRef.current = paused;
  shieldVisibleRef.current = shieldVisible;

  useEffect(() => {
    const container = mountRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const isSoftwareGl = (() => {
      try {
        const probeCanvas = document.createElement('canvas');
        const gl = probeCanvas.getContext('webgl2');
        if (!gl) return true;
        const ext = gl.getExtension('WEBGL_debug_renderer_info');
        const param = ext ? ext.UNMASKED_RENDERER_WEBGL : gl.RENDERER;
        const gpu = String(gl.getParameter(param));
        gl.getExtension('WEBGL_lose_context')?.loseContext();
        return /SwiftShader|llvmpipe|softpipe|Software|Basic Render/i.test(gpu);
      } catch {
        return true;
      }
    })();

    let renderer: THREE.WebGLRenderer;
    try {
      renderer = new THREE.WebGLRenderer({
        antialias: !isSoftwareGl,
        alpha: true,
        powerPreference: 'high-performance',
      });
    } catch {
      setWebglUnavailable(true);
      return;
    }

    renderer.outputColorSpace = THREE.SRGBColorSpace;
    renderer.toneMapping = THREE.ACESFilmicToneMapping;
    renderer.toneMappingExposure = 1.15;
    renderer.setPixelRatio(isSoftwareGl ? 1 : Math.min(window.devicePixelRatio, 2));
    renderer.shadowMap.enabled = !isSoftwareGl;
    renderer.shadowMap.type = THREE.PCFSoftShadowMap;

    const width = container.clientWidth || 540;
    const height = container.clientHeight || 480;
    renderer.setSize(width, height, false);
    renderer.domElement.style.position = 'absolute';
    renderer.domElement.style.inset = '0';
    renderer.domElement.style.display = 'block';
    renderer.domElement.style.width = '100%';
    renderer.domElement.style.height = '100%';
    container.innerHTML = '';
    container.appendChild(renderer.domElement);

    const scene = new THREE.Scene();
    scene.fog = new THREE.FogExp2(0x05070d, 0.045);

    const pmremGenerator = new THREE.PMREMGenerator(renderer);
    const envRT = pmremGenerator.fromScene(new RoomEnvironment(), 0.04);
    scene.environment = envRT.texture;
    pmremGenerator.dispose();

    const camera = new THREE.PerspectiveCamera(42, width / height, 0.1, 100);
    camera.position.set(0, 1.35, 6.2);
    camera.lookAt(0, 0, 0);

    const hemiLight = new THREE.HemisphereLight(0x88d8ff, 0x0b1120, 0.9);
    scene.add(hemiLight);
    const keyLight = new THREE.DirectionalLight(0xfff1e0, 2.2);
    keyLight.position.set(5, 6, 5);
    scene.add(keyLight);
    const rimLight = new THREE.DirectionalLight(0x00e5ff, 1.8);
    rimLight.position.set(-5, -2, -4);
    scene.add(rimLight);

    const disposables: Array<{dispose: () => void}> = [];
    const track = <T extends {dispose: () => void}>(item: T): T => {
      disposables.push(item);
      return item;
    };

    const masterRoot = new THREE.Group();
    scene.add(masterRoot);

    // =========================================================================
    // MODE 1: GLOBAL ATTACK MAP, HEATMAP & DIGITAL SHIELD
    // =========================================================================
    const globeGroup = new THREE.Group();
    masterRoot.add(globeGroup);

    const EARTH_RADIUS = 1.65;
    const maxAniso = renderer.capabilities.getMaxAnisotropy();
    const earthTexture = track(createProceduralEarthTexture(maxAniso));
    const earthGeo = track(new THREE.SphereGeometry(EARTH_RADIUS, 48, 48));
    const earthMat = track(
      new THREE.MeshStandardMaterial({
        map: earthTexture,
        roughness: 0.62,
        metalness: 0.25,
        emissive: new THREE.Color(0x041529),
        emissiveIntensity: 0.45,
      }),
    );
    globeGroup.add(new THREE.Mesh(earthGeo, earthMat));

    const shieldGroup = new THREE.Group();
    const shieldGeo = track(new THREE.IcosahedronGeometry(EARTH_RADIUS * 1.13, 2));
    const shieldWireMat = track(
      new THREE.MeshStandardMaterial({
        color: 0x00e5ff,
        wireframe: true,
        transparent: true,
        opacity: 0.24,
        roughness: 0.2,
        metalness: 0.85,
      }),
    );
    shieldGroup.add(new THREE.Mesh(shieldGeo, shieldWireMat));

    const haloGeo = track(new THREE.SphereGeometry(EARTH_RADIUS * 1.17, 36, 36));
    const haloMat = track(
      new THREE.MeshPhysicalMaterial({
        color: 0x00e5ff,
        transparent: true,
        opacity: 0.08,
        roughness: 0.1,
        metalness: 0.0,
        clearcoat: 1.0,
        depthWrite: false,
        side: THREE.BackSide,
      }),
    );
    shieldGroup.add(new THREE.Mesh(haloGeo, haloMat));
    globeGroup.add(shieldGroup);

    const outerRingGeo = track(new THREE.TorusGeometry(EARTH_RADIUS * 1.38, 0.018, 12, 96));
    const ringMatOuter = track(
      new THREE.MeshStandardMaterial({
        color: 0x94a3b8,
        metalness: 0.92,
        roughness: 0.18,
      }),
    );
    const outerRing = new THREE.Mesh(outerRingGeo, ringMatOuter);
    outerRing.rotation.x = Math.PI * 0.44;
    outerRing.rotation.y = 0.25;
    globeGroup.add(outerRing);

    const innerRingGeo = track(new THREE.TorusGeometry(EARTH_RADIUS * 1.26, 0.01, 10, 84));
    const ringMatInner = track(
      new THREE.MeshStandardMaterial({
        color: 0x00ff88,
        emissive: new THREE.Color(0x00ff88),
        emissiveIntensity: 0.55,
        metalness: 0.65,
        roughness: 0.25,
      }),
    );
    const innerRing = new THREE.Mesh(innerRingGeo, ringMatInner);
    innerRing.rotation.x = -Math.PI * 0.36;
    innerRing.rotation.z = 0.4;
    globeGroup.add(innerRing);

    const scanRingGeo = track(new THREE.TorusGeometry(EARTH_RADIUS * 1.08, 0.012, 8, 72));
    const scanRingMat = track(
      new THREE.MeshBasicMaterial({color: 0x00e5ff, transparent: true, opacity: 0.55}),
    );
    const scanRing = new THREE.Mesh(scanRingGeo, scanRingMat);
    scanRing.rotation.x = Math.PI / 2;
    globeGroup.add(scanRing);

    // Composite satellite relays
    const satGroup = new THREE.Group();
    const satBodyGeo = track(new THREE.OctahedronGeometry(0.085, 0));
    const satWingGeo = track(new THREE.BoxGeometry(0.32, 0.015, 0.085));
    const satCoreGeo = track(new THREE.SphereGeometry(0.04, 10, 10));
    const satBodyMat = track(new THREE.MeshStandardMaterial({color: 0xe2e8f0, metalness: 0.9, roughness: 0.2}));
    const satWingMat = track(new THREE.MeshStandardMaterial({color: 0x0284c7, metalness: 0.5, roughness: 0.45}));
    const satCoreMat = track(new THREE.MeshBasicMaterial({color: 0x00ff88}));

    const satellites: Array<{mesh: THREE.Group; radius: number; speed: number; phase: number; tilt: number}> = [];
    for (let i = 0; i < 3; i++) {
      const unit = new THREE.Group();
      unit.add(new THREE.Mesh(satBodyGeo, satBodyMat));
      unit.add(new THREE.Mesh(satWingGeo, satWingMat));
      const beacon = new THREE.Mesh(satCoreGeo, satCoreMat);
      beacon.position.y = 0.08;
      unit.add(beacon);
      satGroup.add(unit);
      satellites.push({mesh: unit, radius: 2.38 + i * 0.18, speed: 0.36 + i * 0.14, phase: (i * Math.PI * 2) / 3, tilt: 0.35 + i * 0.28});
    }
    globeGroup.add(satGroup);

    // SOC Hub nodes + threat heatmap rings
    const hubVectors = SOC_HUBS.map((h) => latLonToVector3(h.lat, h.lon, EARTH_RADIUS * 1.015, new THREE.Vector3()));
    const hubNodeGeo = track(new THREE.SphereGeometry(0.042, 12, 12));
    const hubNodeMat = track(new THREE.MeshBasicMaterial({color: 0xffffff}));
    const hubInstanced = new THREE.InstancedMesh(hubNodeGeo, hubNodeMat, SOC_HUBS.length);
    const heatRingGeo = track(new THREE.RingGeometry(0.06, 0.12, 24));
    const heatRings: Array<{mesh: THREE.Mesh; baseScale: number; phase: number}> = [];

    SOC_HUBS.forEach((hub, idx) => {
      _tmpMat.compose(hubVectors[idx], _tmpQuat.identity(), _tmpScale);
      hubInstanced.setMatrixAt(idx, _tmpMat);
      hubInstanced.setColorAt(idx, new THREE.Color(hub.color));

      const hrMat = track(
        new THREE.MeshBasicMaterial({
          color: hub.heat > 0.85 ? 0xff3b3b : hub.color,
          transparent: true,
          opacity: 0.42,
          side: THREE.DoubleSide,
          depthWrite: false,
        }),
      );
      const hr = new THREE.Mesh(heatRingGeo, hrMat);
      hr.position.copy(hubVectors[idx]).multiplyScalar(1.008);
      hr.lookAt(hubVectors[idx].clone().multiplyScalar(2));
      globeGroup.add(hr);
      heatRings.push({mesh: hr, baseScale: 0.8 + hub.heat * 0.8, phase: idx * 0.7});
    });
    hubInstanced.instanceMatrix.needsUpdate = true;
    if (hubInstanced.instanceColor) hubInstanced.instanceColor.needsUpdate = true;
    hubInstanced.computeBoundingSphere();
    globeGroup.add(hubInstanced);

    const arcCurves: THREE.QuadraticBezierCurve3[] = [];
    const arcMatNormal = track(new THREE.MeshBasicMaterial({color: 0x00e5ff, transparent: true, opacity: 0.42}));
    const arcMatAlert = track(new THREE.MeshBasicMaterial({color: 0xff3b3b, transparent: true, opacity: 0.55}));
    ARC_PAIRS.forEach(([aIdx, bIdx, isAlert]) => {
      const start = hubVectors[aIdx];
      const end = hubVectors[bIdx];
      const mid = start.clone().add(end).multiplyScalar(0.5);
      const dist = start.distanceTo(end);
      mid.normalize().multiplyScalar(EARTH_RADIUS + 0.34 + dist * 0.16);
      const curve = new THREE.QuadraticBezierCurve3(start, mid, end);
      arcCurves.push(curve);
      const tubeGeo = track(new THREE.TubeGeometry(curve, 26, 0.009, 6, false));
      globeGroup.add(new THREE.Mesh(tubeGeo, isAlert ? arcMatAlert : arcMatNormal));
    });

    const packetGeo = track(new THREE.SphereGeometry(0.032, 8, 8));
    const packetMat = track(new THREE.MeshBasicMaterial({color: 0xffffff}));
    const packetCount = arcCurves.length * 2;
    const packetInstanced = new THREE.InstancedMesh(packetGeo, packetMat, packetCount);
    packetInstanced.frustumCulled = false;
    const packetStates = Array.from({length: packetCount}, (_, i) => ({
      curveIdx: i % arcCurves.length,
      t: (i * 0.37) % 1,
      speed: 0.24 + (i % 4) * 0.07,
      isAlert: ARC_PAIRS[i % arcCurves.length][2],
    }));
    packetStates.forEach((p, idx) => {
      packetInstanced.setColorAt(idx, new THREE.Color(p.isAlert ? 0xff5555 : 0x00ff88));
    });
    if (packetInstanced.instanceColor) packetInstanced.instanceColor.needsUpdate = true;
    globeGroup.add(packetInstanced);

    // =========================================================================
    // MODE 2: AI NEURAL DEFENSE NETWORK
    // =========================================================================
    const neuralGroup = new THREE.Group();
    neuralGroup.visible = false;
    masterRoot.add(neuralGroup);

    const layerSpecs = [
      {x: -2.1, count: 6, radius: 1.05, color: 0x00e5ff},
      {x: -0.7, count: 9, radius: 1.35, color: 0x7c3aed},
      {x: 0.7, count: 8, radius: 1.25, color: 0x00ff88},
      {x: 2.1, count: 4, radius: 0.8, color: 0xf59e0b},
    ];
    const layerPositions: THREE.Vector3[][] = [];
    const neuronGeo = track(new THREE.SphereGeometry(0.11, 18, 18));
    const neuronRingGeo = track(new THREE.TorusGeometry(0.16, 0.012, 8, 24));
    const neuronRingMat = track(new THREE.MeshStandardMaterial({color: 0x94a3b8, metalness: 0.9, roughness: 0.2}));

    layerSpecs.forEach((layer, lIdx) => {
      const mat = track(
        new THREE.MeshStandardMaterial({
          color: layer.color,
          emissive: new THREE.Color(layer.color),
          emissiveIntensity: 0.5,
          metalness: 0.65,
          roughness: 0.22,
        }),
      );
      const pts: THREE.Vector3[] = [];
      for (let i = 0; i < layer.count; i++) {
        const angle = (i / layer.count) * Math.PI * 2 + lIdx * 0.4;
        const pos = new THREE.Vector3(
          layer.x,
          Math.cos(angle) * layer.radius * 0.85,
          Math.sin(angle) * layer.radius * 0.85,
        );
        pts.push(pos);
        const nodeGroup = new THREE.Group();
        nodeGroup.position.copy(pos);
        nodeGroup.add(new THREE.Mesh(neuronGeo, mat));
        const halo = new THREE.Mesh(neuronRingGeo, neuronRingMat);
        halo.rotation.y = Math.PI / 2;
        nodeGroup.add(halo);
        neuralGroup.add(nodeGroup);
      }
      layerPositions.push(pts);
    });

    const neuralEdges: Array<{start: THREE.Vector3; end: THREE.Vector3}> = [];
    const edgeVerts: number[] = [];
    for (let l = 0; l < layerPositions.length - 1; l++) {
      const curr = layerPositions[l];
      const next = layerPositions[l + 1];
      curr.forEach((a, i) => {
        for (let k = 0; k < 3; k++) {
          const b = next[(i + k * 2) % next.length];
          neuralEdges.push({start: a, end: b});
          edgeVerts.push(a.x, a.y, a.z, b.x, b.y, b.z);
        }
      });
    }
    const edgeGeo = track(new THREE.BufferGeometry());
    edgeGeo.setAttribute('position', new THREE.Float32BufferAttribute(edgeVerts, 3));
    const edgeMat = track(new THREE.LineBasicMaterial({color: 0x00e5ff, transparent: true, opacity: 0.28}));
    neuralGroup.add(new THREE.LineSegments(edgeGeo, edgeMat));

    const signalCount = Math.min(neuralEdges.length, 32);
    const signalGeo = track(new THREE.SphereGeometry(0.04, 8, 8));
    const signalMat = track(new THREE.MeshBasicMaterial({color: 0x00ff88}));
    const signalInstanced = new THREE.InstancedMesh(signalGeo, signalMat, signalCount);
    signalInstanced.frustumCulled = false;
    neuralGroup.add(signalInstanced);

    // =========================================================================
    // MODE 3: CLOUD & ZERO TRUST ARCHITECTURE
    // =========================================================================
    const ztGroup = new THREE.Group();
    ztGroup.visible = false;
    masterRoot.add(ztGroup);

    // Central Identity Policy Core (composite 3-part core)
    const ztCoreGroup = new THREE.Group();
    const ztCoreGeo = track(new THREE.OctahedronGeometry(0.55, 0));
    const ztCoreMat = track(
      new THREE.MeshStandardMaterial({
        color: 0x00e5ff,
        emissive: new THREE.Color(0x0284c7),
        emissiveIntensity: 0.6,
        metalness: 0.85,
        roughness: 0.16,
      }),
    );
    ztCoreGroup.add(new THREE.Mesh(ztCoreGeo, ztCoreMat));
    const ztCoreShellGeo = track(new THREE.IcosahedronGeometry(0.76, 1));
    const ztCoreShellMat = track(
      new THREE.MeshStandardMaterial({color: 0x00ff88, wireframe: true, transparent: true, opacity: 0.35}),
    );
    ztCoreGroup.add(new THREE.Mesh(ztCoreShellGeo, ztCoreShellMat));
    ztGroup.add(ztCoreGroup);

    // 3 Cloud micro-segmentation tiers (stacked translucent discs + workload cubes)
    const tierConfigs = [
      {y: -1.15, r: 2.15, color: 0x00e5ff, nodes: 6},
      {y: 0.0, r: 1.75, color: 0x7c3aed, nodes: 5},
      {y: 1.15, r: 1.35, color: 0x00ff88, nodes: 4},
    ];
    const ztWorkloadGeo = track(new THREE.BoxGeometry(0.24, 0.24, 0.24));
    const ztTierGroups: THREE.Group[] = [];

    tierConfigs.forEach((tier) => {
      const tg = new THREE.Group();
      tg.position.y = tier.y;
      const ringG = track(new THREE.TorusGeometry(tier.r, 0.02, 10, 72));
      const ringM = track(
        new THREE.MeshStandardMaterial({
          color: tier.color,
          emissive: new THREE.Color(tier.color),
          emissiveIntensity: 0.4,
          metalness: 0.85,
          roughness: 0.2,
        }),
      );
      const ringMesh = new THREE.Mesh(ringG, ringM);
      ringMesh.rotation.x = Math.PI / 2;
      tg.add(ringMesh);

      const nodeM = track(
        new THREE.MeshStandardMaterial({color: 0xe2e8f0, metalness: 0.85, roughness: 0.22}),
      );
      for (let i = 0; i < tier.nodes; i++) {
        const a = (i / tier.nodes) * Math.PI * 2;
        const box = new THREE.Mesh(ztWorkloadGeo, nodeM);
        box.position.set(Math.cos(a) * tier.r, 0, Math.sin(a) * tier.r);
        tg.add(box);
      }
      ztGroup.add(tg);
      ztTierGroups.push(tg);
    });

    // =========================================================================
    // MODE 4: ATTACK CHAIN & DEFENSE-IN-DEPTH SHIELD MATRIX
    // =========================================================================
    const chainGroup = new THREE.Group();
    chainGroup.visible = false;
    masterRoot.add(chainGroup);

    const shieldRadii = [0.65, 1.15, 1.65, 2.15];
    const shieldColors = [0x00ff88, 0x00e5ff, 0x7c3aed, 0xf59e0b];
    const chainRings: THREE.Mesh[] = [];
    shieldRadii.forEach((r, idx) => {
      const geo = track(new THREE.TorusGeometry(r, 0.026, 12, 80));
      const mat = track(
        new THREE.MeshStandardMaterial({
          color: shieldColors[idx],
          emissive: new THREE.Color(shieldColors[idx]),
          emissiveIntensity: 0.45,
          metalness: 0.85,
          roughness: 0.18,
        }),
      );
      const mesh = new THREE.Mesh(geo, mat);
      mesh.rotation.x = idx % 2 === 0 ? 0.5 : -0.45;
      mesh.rotation.y = idx * 0.6;
      chainGroup.add(mesh);
      chainRings.push(mesh);
    });

    const vaultCoreGeo = track(new THREE.DodecahedronGeometry(0.42, 0));
    const vaultCoreMat = track(
      new THREE.MeshStandardMaterial({
        color: 0x00ff88,
        emissive: new THREE.Color(0x059669),
        emissiveIntensity: 0.65,
        metalness: 0.9,
        roughness: 0.15,
      }),
    );
    const vaultCore = new THREE.Mesh(vaultCoreGeo, vaultCoreMat);
    chainGroup.add(vaultCore);

    // Incoming threat vectors intercepted at perimeter ring
    const threatGeo = track(new THREE.ConeGeometry(0.055, 0.18, 6));
    const threatMat = track(new THREE.MeshBasicMaterial({color: 0xff3b3b}));
    const threatCount = 14;
    const threatInstanced = new THREE.InstancedMesh(threatGeo, threatMat, threatCount);
    threatInstanced.frustumCulled = false;
    const threatAngles = Array.from({length: threatCount}, (_, i) => ({
      theta: (i / threatCount) * Math.PI * 2,
      phi: ((i % 5) - 2) * 0.35,
      phase: (i * 0.19) % 1,
    }));
    chainGroup.add(threatInstanced);

    // Shared ambient starfield
    const starCount = 260;
    const starPositions = new Float32Array(starCount * 3);
    for (let i = 0; i < starCount; i++) {
      const r = 5.2 + ((i * 19) % 55) * 0.1;
      const theta = i * 2.399963;
      const phi = Math.acos(1 - (2 * (i + 0.5)) / starCount);
      starPositions[i * 3] = r * Math.sin(phi) * Math.cos(theta);
      starPositions[i * 3 + 1] = r * Math.cos(phi);
      starPositions[i * 3 + 2] = r * Math.sin(phi) * Math.sin(theta);
    }
    const starGeo = track(new THREE.BufferGeometry());
    starGeo.setAttribute('position', new THREE.BufferAttribute(starPositions, 3));
    const starMat = track(new THREE.PointsMaterial({color: 0x94a3b8, size: 0.032, transparent: true, opacity: 0.6}));
    const stars = new THREE.Points(starGeo, starMat);
    scene.add(stars);

    if (!isSoftwareGl) {
      renderer.compile(scene, camera);
    }

    // Pointer interaction
    let targetPointerX = 0;
    let targetPointerY = 0;
    let isDragging = false;
    let lastDragX = 0;
    let dragRotationOffset = 0;
    let lastResetSignal = resetSignalRef.current;

    const onPointerMove = (e: PointerEvent) => {
      const rect = renderer.domElement.getBoundingClientRect();
      targetPointerX = ((e.clientX - rect.left) / rect.width - 0.5) * 2;
      targetPointerY = ((e.clientY - rect.top) / rect.height - 0.5) * 2;
      if (isDragging) {
        const dx = e.clientX - lastDragX;
        dragRotationOffset += dx * 0.0065;
        lastDragX = e.clientX;
      }
    };
    const onPointerDown = (e: PointerEvent) => {
      isDragging = true;
      lastDragX = e.clientX;
    };
    const onPointerUp = () => {
      isDragging = false;
    };

    renderer.domElement.addEventListener('pointermove', onPointerMove);
    renderer.domElement.addEventListener('pointerdown', onPointerDown);
    window.addEventListener('pointerup', onPointerUp);

    const onContextLost = (e: Event) => {
      e.preventDefault();
    };
    renderer.domElement.addEventListener('webglcontextlost', onContextLost);

    let disposed = false;
    let resizeRafId = 0;
    let lastW = Math.round(width);
    let lastH = Math.round(height);
    const resizeObserver = new ResizeObserver((entries) => {
      const entry = entries[0];
      if (!entry) return;
      const w = Math.max(Math.round(entry.contentRect.width), 200);
      const h = Math.max(Math.round(entry.contentRect.height), 200);
      if (w === lastW && h === lastH) return;
      cancelAnimationFrame(resizeRafId);
      resizeRafId = requestAnimationFrame(() => {
        if (disposed) return;
        lastW = w;
        lastH = h;
        camera.aspect = w / h;
        camera.updateProjectionMatrix();
        renderer.setSize(w, h, false);
      });
    });
    resizeObserver.observe(container);

    let frameId = 0;
    let elapsed = 0;
    let lastTime = performance.now();

    function afterDraw(cb: () => void) {
      const gl = renderer.getContext() as WebGL2RenderingContext;
      const sync = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
      gl.flush();
      const poll = () => {
        if (disposed) {
          if (sync) gl.deleteSync(sync);
          return;
        }
        const state = sync && gl.getSyncParameter(sync, gl.SYNC_STATUS);
        if (state === gl.UNSIGNALED) {
          frameId = window.setTimeout(poll, 5);
        } else {
          if (sync) gl.deleteSync(sync);
          frameId = window.setTimeout(cb, 80);
        }
      };
      frameId = window.setTimeout(poll, 5);
    }

    function tick() {
      if (disposed) return;
      const now = performance.now();
      const dt = Math.min((now - lastTime) / 1000, 0.1);
      lastTime = now;

      if (resetSignalRef.current !== lastResetSignal) {
        dragRotationOffset = 0;
        targetPointerX = 0;
        targetPointerY = 0;
        lastResetSignal = resetSignalRef.current;
      }

      const activeMode = modeRef.current;
      globeGroup.visible = activeMode === 'globe';
      neuralGroup.visible = activeMode === 'neural';
      ztGroup.visible = activeMode === 'zerotrust';
      chainGroup.visible = activeMode === 'attackchain';

      if (!pausedRef.current && !prefersReducedMotion) {
        elapsed += dt;
      }

      const desiredRotY = elapsed * 0.2 + dragRotationOffset;
      masterRoot.rotation.y = THREE.MathUtils.damp(masterRoot.rotation.y, desiredRotY, 4, dt);
      masterRoot.rotation.x = THREE.MathUtils.damp(masterRoot.rotation.x, targetPointerY * 0.2, 4, dt);

      if (activeMode === 'globe') {
        shieldGroup.visible = shieldVisibleRef.current;
        shieldGroup.rotation.y = -elapsed * 0.14;
        outerRing.rotation.z = elapsed * 0.18;
        innerRing.rotation.z = -elapsed * 0.24;

        const scanY = Math.sin(elapsed * 0.9) * (EARTH_RADIUS * 0.85);
        const scanRadiusScale = Math.sqrt(Math.max(0.05, 1 - (scanY / (EARTH_RADIUS * 1.05)) ** 2));
        scanRing.position.y = scanY;
        scanRing.scale.set(scanRadiusScale, scanRadiusScale, 1);

        heatRings.forEach((h) => {
          const s = h.baseScale * (0.85 + Math.sin(elapsed * 2.4 + h.phase) * 0.25);
          h.mesh.scale.set(s, s, 1);
        });

        satellites.forEach((sat) => {
          const a = elapsed * sat.speed + sat.phase;
          sat.mesh.position.set(
            Math.cos(a) * sat.radius,
            Math.sin(a * 1.3) * Math.sin(sat.tilt) * 1.1,
            Math.sin(a) * sat.radius,
          );
          sat.mesh.lookAt(0, 0, 0);
        });

        packetStates.forEach((p, idx) => {
          if (!pausedRef.current && !prefersReducedMotion) {
            p.t = (p.t + dt * p.speed) % 1;
          }
          arcCurves[p.curveIdx].getPoint(p.t, _vecA);
          _tmpMat.compose(_vecA, _tmpQuat.identity(), _tmpScale);
          packetInstanced.setMatrixAt(idx, _tmpMat);
        });
        packetInstanced.instanceMatrix.needsUpdate = true;
      } else if (activeMode === 'neural') {
        for (let i = 0; i < signalCount; i++) {
          const edge = neuralEdges[i % neuralEdges.length];
          const progress = (elapsed * 0.55 + i * 0.13) % 1;
          _vecA.lerpVectors(edge.start, edge.end, progress);
          _tmpMat.compose(_vecA, _tmpQuat.identity(), _tmpScale);
          signalInstanced.setMatrixAt(i, _tmpMat);
        }
        signalInstanced.instanceMatrix.needsUpdate = true;
      } else if (activeMode === 'zerotrust') {
        ztCoreGroup.rotation.y = elapsed * 0.7;
        ztCoreGroup.rotation.x = Math.sin(elapsed * 0.5) * 0.25;
        ztTierGroups.forEach((tg, i) => {
          tg.rotation.y = elapsed * (i % 2 === 0 ? 0.35 : -0.45);
        });
      } else if (activeMode === 'attackchain') {
        vaultCore.rotation.y = elapsed * 0.8;
        chainRings.forEach((ring, i) => {
          ring.rotation.z = elapsed * (i % 2 === 0 ? 0.4 : -0.5);
          ring.visible = i < 3 || shieldVisibleRef.current;
        });
        threatAngles.forEach((th, i) => {
          const p = (elapsed * 0.45 + th.phase) % 1;
          const dist = THREE.MathUtils.lerp(3.4, shieldVisibleRef.current ? 2.2 : 0.9, p);
          _tmpPos.set(
            Math.cos(th.theta) * Math.cos(th.phi) * dist,
            Math.sin(th.phi) * dist,
            Math.sin(th.theta) * Math.cos(th.phi) * dist,
          );
          _vecB.copy(_tmpPos).negate().normalize();
          _tmpQuat.setFromUnitVectors(_upVec, _vecB);
          const s = p > 0.88 ? (1 - p) * 8 : 1;
          _tmpScale.set(s, s, s);
          _tmpMat.compose(_tmpPos, _tmpQuat, _tmpScale);
          threatInstanced.setMatrixAt(i, _tmpMat);
        });
        _tmpScale.set(1, 1, 1);
        threatInstanced.instanceMatrix.needsUpdate = true;
      }

      stars.rotation.y = elapsed * 0.025;
      camera.position.x = THREE.MathUtils.damp(camera.position.x, targetPointerX * 0.5, 3, dt);
      camera.position.y = THREE.MathUtils.damp(camera.position.y, 1.35 - targetPointerY * 0.35, 3, dt);
      camera.lookAt(0, 0, 0);

      renderer.render(scene, camera);

      if (prefersReducedMotion) return;
      if (isSoftwareGl) afterDraw(tick);
      else frameId = requestAnimationFrame(tick);
    }

    tick();

    return () => {
      disposed = true;
      cancelAnimationFrame(frameId);
      cancelAnimationFrame(resizeRafId);
      clearTimeout(frameId);
      resizeObserver.disconnect();
      renderer.domElement.removeEventListener('pointermove', onPointerMove);
      renderer.domElement.removeEventListener('pointerdown', onPointerDown);
      window.removeEventListener('pointerup', onPointerUp);
      renderer.domElement.removeEventListener('webglcontextlost', onContextLost);
      disposables.forEach((d) => d.dispose());
      envRT.dispose();
      renderer.dispose();
    };
  }, []);

  const activeMeta = VIZ_MODES.find((m) => m.id === vizMode) ?? VIZ_MODES[0];

  const modeIcon = (id: VizMode) => {
    switch (id) {
      case 'globe':
        return <Globe className="h-3.5 w-3.5" />;
      case 'neural':
        return <Cpu className="h-3.5 w-3.5" />;
      case 'zerotrust':
        return <Cloud className="h-3.5 w-3.5" />;
      case 'attackchain':
        return <Shield className="h-3.5 w-3.5" />;
    }
  };

  return (
    <div
      className={`relative h-full w-full overflow-hidden rounded-2xl border border-slate-200/80 bg-[#05070D] dark:border-slate-800/80 ${
        compactHeight ? 'min-h-[360px]' : 'min-h-[440px]'
      }`}
    >
      {webglUnavailable ? (
        <div className="flex h-full min-h-[420px] flex-col items-center justify-center p-8 text-center">
          <Shield className="h-14 w-14 text-cyan-400" />
          <p className="mt-4 font-display text-lg font-semibold text-white">
            3D Cyber Visualization Telemetry
          </p>
          <p className="mt-1 max-w-sm text-sm text-slate-400">
            Interactive WebGL rendering is unavailable on this browser. All SOC, threat intelligence, and Jarvis AI features remain active.
          </p>
        </div>
      ) : (
        <div
          ref={mountRef}
          className={`relative h-full w-full cursor-grab active:cursor-grabbing ${
            compactHeight ? 'min-h-[360px]' : 'min-h-[440px]'
          }`}
          aria-label={`Interactive 3D visualization: ${activeMeta.spec}`}
        />
      )}

      {/* Minimal top-left static spec label */}
      <div className="pointer-events-none absolute top-4 left-4 rounded-lg border border-slate-700/60 bg-[#05070D]/90 px-3 py-1.5">
        <p className="font-mono text-xs text-cyan-300 tabular-nums">
          {activeMeta.spec} · Drag to Orbit
        </p>
      </div>

      {/* Unified Collapsible Bottom Control Dock (solid dark surface, zero backdrop-blur over WebGL) */}
      <div className="absolute bottom-4 left-1/2 flex max-w-[94%] -translate-x-1/2 flex-col items-center">
        <button
          type="button"
          onClick={() => setDockOpen((prev) => !prev)}
          className="mb-1.5 rounded-md border border-slate-700/70 bg-[#0B1120]/95 px-2.5 py-1 text-[11px] font-medium text-slate-300 transition-colors hover:text-white whitespace-nowrap"
        >
          {dockOpen ? 'Hide Controls' : 'Show Controls'}
        </button>

        {dockOpen && (
          <div className="flex flex-wrap items-center justify-center gap-1 rounded-xl border border-slate-700/70 bg-[#0B1120]/95 p-1.5 shadow-lg">
            {VIZ_MODES.map((m) => (
              <button
                key={m.id}
                type="button"
                onClick={() => setVizMode(m.id)}
                className={`flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                  vizMode === m.id
                    ? 'bg-cyan-400 text-slate-950'
                    : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                }`}
              >
                {modeIcon(m.id)}
                {m.label}
              </button>
            ))}

            <span className="mx-1 h-4 w-px bg-slate-700/80" aria-hidden="true" />

            <button
              type="button"
              onClick={() => setPaused((p) => !p)}
              className="flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap"
            >
              {paused ? <Play className="h-3.5 w-3.5 text-emerald-400" /> : <Pause className="h-3.5 w-3.5 text-cyan-400" />}
              {paused ? 'Resume' : 'Pause'}
            </button>

            {(vizMode === 'globe' || vizMode === 'attackchain') && (
              <button
                type="button"
                onClick={() => setShieldVisible((v) => !v)}
                className="flex items-center gap-1 rounded-lg px-2.5 py-1.5 text-xs font-medium text-slate-200 transition-colors hover:bg-slate-800 whitespace-nowrap"
              >
                {shieldVisible ? <Eye className="h-3.5 w-3.5 text-cyan-400" /> : <EyeOff className="h-3.5 w-3.5 text-slate-400" />}
                Shield
              </button>
            )}

            <button
              type="button"
              onClick={() => {
                resetSignalRef.current += 1;
              }}
              aria-label="Reset 3D camera"
              className="flex items-center gap-1 rounded-lg px-2 py-1.5 text-xs font-medium text-slate-300 transition-colors hover:bg-slate-800 whitespace-nowrap"
            >
              <RotateCcw className="h-3.5 w-3.5" />
            </button>
          </div>
        )}
      </div>
    </div>
  );
};
