import type { CostModelKey } from '../types/infratwin';

export interface CostModelDescriptor {
  key: CostModelKey;
  title: string;
  shortName: string;
  badge: string;
  audience: string;
  summary: string;
  formula: string;
  weights: { label: string; tone?: 'ok' | 'warn' | 'crit' | 'muted' }[];
  whenToUse: string;
  limitations: string;
}

export const COST_MODEL_CATALOG: CostModelDescriptor[] = [
  {
    key: 'ponemon_ibm',
    title: 'Benchmark Ponemon / IBM (SLE – pełny koszt incydentu)',
    shortName: 'Ponemon / IBM (SLE)',
    badge: 'Standard branżowy',
    audience: 'CISO, architekci, raporty zarządcze, porównanie przed/po utwardzeniu',
    summary:
      'Wycenia pełny oczekiwany koszt pojedynczego incydentu (Single Loss Expectancy) łącząc bezpośrednie straty operacyjne (przestój, SLA, DFIR, odtworzenie) z rynkowym kosztem za wycieknięty rekord danych (RODO/PCI), stratami wizerunkowymi oraz statystycznie oczekiwanymi karami regulacyjnymi.',
    formula: 'SLE = Przestój + SLA + Wyciek (100%) + DFIR + Odtworzenie + Reputacja + Kary oczekiwane',
    weights: [
      { label: 'Przestój / SLA: 100%', tone: 'ok' },
      { label: 'Wyciek danych: 100%', tone: 'warn' },
      { label: 'Reputacja i okup: 100%', tone: 'warn' },
      { label: 'Kary prawne: Oczekiwane', tone: 'warn' },
    ],
    whenToUse:
      'Najlepszy punkt odniesienia do codziennej analizy architektury oraz porównywania efektu dodania zabezpieczeń (WAF, MFA, mTLS, backup).',
    limitations:
      'Zakłada 100% materializacji przełamanych ścieżek (nie waży strat prawdopodobieństwem P, jak FAIR).',
  },
  {
    key: 'fair_ale',
    title: 'FAIR – Wartość oczekiwana ryzyka (Primary + Secondary × P)',
    shortName: 'FAIR (Expected Loss)',
    badge: 'Open FAIR / ISO 27005',
    audience: 'Analiza ROI inwestycji w cyberbezpieczeństwo, zarządzanie ryzykiem portfelowym',
    summary:
      'Metodyka Open FAIR (Factor Analysis of Information Risk): rozdziela straty pierwotne (przestój, DFIR, odtworzenie) od wtórnych (kary, reputacja, wyciek) i waży je prawdopodobieństwem przełamania konkretnego komponentu (P) oraz prawdopodobieństwem materializacji strat wtórnych (SLF 55–85%).',
    formula: 'FAIR = Σ (Primary_i × P_i) + Σ (Secondary_i × P_i × SLF[0.55–0.85])',
    weights: [
      { label: 'Ważenie przez P przełamania', tone: 'ok' },
      { label: 'Dane: 85% × P', tone: 'ok' },
      { label: 'Kary / Okup: 65% × P', tone: 'ok' },
      { label: 'Reputacja: 55% × P', tone: 'muted' },
    ],
    whenToUse:
      'Gdy liczysz zwrot z inwestycji (ROI) dla konkretnego zabezpieczenia i chcesz uniknąć zawyżania strat ze ścieżek o niskim prawdopodobieństwie (np. 30–40%).',
    limitations:
      'Zaniża koszt w scenariuszu „co jeśli incydent już na pewno się wydarzy” – do testu płynności finansowej lepszy jest Ponemon lub Stress-Test.',
  },
  {
    key: 'conservative_direct',
    title: 'Konserwatywny / Księgowy (wyłącznie straty bezpośrednie)',
    shortName: 'Księgowy (Direct Only)',
    badge: 'Budżet / CFO',
    audience: 'CFO, księgowość, tworzenie twardych rezerw finansowych',
    summary:
      'Uwzględnia wyłącznie twarde, łatwe do udokumentowania koszty bezpośrednie: zadeklarowany przestój, kary umowne SLA, wymianę sprzętu, 90% kosztów DFIR/DR oraz minimalny koszt obsługi prawnej wycieku (40%) i konserwatywne kary (35%). Całkowicie zeruje miękkie straty wizerunkowe i hipotetyczny okup.',
    formula: 'Direct = Przestój + SLA + Odtworzenie + 90% DFIR + 40% Obsługa danych + 35% Kary (0% Reputacja/Okup)',
    weights: [
      { label: 'Przestój / SLA / Sprzęt: 100%', tone: 'ok' },
      { label: 'Obsługa danych: 40%', tone: 'muted' },
      { label: 'Kary prawne: 35%', tone: 'muted' },
      { label: 'Reputacja i okup: 0%', tone: 'muted' },
    ],
    whenToUse:
      'W rozmowach z działem finansowym, gdy potrzebujesz niepodważalnego dolnego oszacowania strat bez subiektywnych kwot wizerunkowych.',
    limitations:
      'Może istotnie niedoszacować pełny wpływ biznesowy długotrwałego wycieku danych lub utraty zaufania klientów.',
  },
  {
    key: 'worst_case_stress',
    title: 'Stress-Test / Worst-Case (DORA · KNF · Zarząd)',
    shortName: 'Stress-Test (Worst-Case)',
    badge: 'DORA / Stress-Test',
    audience: 'Zarząd, instytucje finansowe (DORA / KNF), dobór sumy ubezpieczenia cyber',
    summary:
      'Scenariusz skrajnie pesymistyczny do testów wytrzymałości kapitałowej: przyjmuje maksymalne ustawowe kary regulacyjne (np. do 4% obrotu w RODO / 2% w NIS2), przestój w szczycie sprzedażowym (+25%), pilną interwencję DFIR 24/7 (+35%), zwiększoną skalę wycieku (+30%) oraz pełny szok wizerunkowy (+50%).',
    formula: 'Stress = 1.25×Przestój + 1.15×SLA + 1.30×Wyciek + 1.35×DFIR + 1.50×Reputacja + Maks. kary ustawowe',
    weights: [
      { label: 'Przestój: 125% · DFIR: 135%', tone: 'crit' },
      { label: 'Wyciek danych: 130%', tone: 'crit' },
      { label: 'Reputacja: 150%', tone: 'crit' },
      { label: 'Kary: MAKS. ustawowe', tone: 'crit' },
    ],
    whenToUse:
      'Gdy sprawdzasz, czy organizacja przetrwa najczarniejszy realistyczny scenariusz, planujesz górny limit polisy cyber lub raportujesz stress-testy DORA/NIS2.',
    limitations:
      'Niskie prawdopodobieństwo jednoczesnego wystąpienia wszystkich maksimów – nie używaj tej kwoty jako typowego kosztu średniego incydentu.',
  },
];

export function getCostModelDescriptor(key: CostModelKey): CostModelDescriptor {
  return COST_MODEL_CATALOG.find((m) => m.key === key) ?? COST_MODEL_CATALOG[0];
}
