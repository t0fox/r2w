//! Перенос crates/r2o-controller/src/geneva_compile.rs из R2O e34cb8a
//! (AGPL-3.0-only). Компилируем только fragment, для duplicate возвращаем
//! явную ошибку вместо изготовления и отправки изменённой копии.
use std::fmt;

use super::parser::{GenevaAction, GenevaActionKind, GenevaLayer, GenevaStrategy, GenevaValue};

/// Ошибка компиляции Geneva-стратегии.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenevaCompileError(String);

impl GenevaCompileError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for GenevaCompileError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for GenevaCompileError {}

fn compile_text(
    strategy: &GenevaStrategy,
    payload: &[u8],
    flags: u16,
    plan_id: [u8; 16],
) -> Result<String, GenevaCompileError> {
    if !strategy.inbound.is_empty() {
        return Err(GenevaCompileError::new(
            "входящий лес Geneva не выражается TCP-планом R2OP",
        ));
    }
    if strategy.out.len() != 1 {
        return Err(GenevaCompileError::new(format!(
            "R2OP-план выражает одно дерево, а в стратегии {}",
            strategy.out.len()
        )));
    }
    let tree = &strategy.out[0];
    if tree.trigger.layer != GenevaLayer::Tcp
        || tree.trigger.field != "flags"
        || tree.trigger.wildcard
        || tree.trigger.gas.is_some()
    {
        return Err(GenevaCompileError::new(
            "поддержан только точный триггер [TCP:flags:PA]",
        ));
    }
    // Geneva сравнивает каноническую строку из заголовка. AP и числовое
    // значение 24 в исходной стратегии не совпадают с PA даже при той же маске.
    if !matches!(&tree.trigger.value, GenevaValue::Text(value) if value == "PA") {
        return Err(GenevaCompileError::new(
            "TCP-стратегия R2OP поддерживает только триггер PA на ClientHello",
        ));
    }
    if flags != 0x18 {
        return Err(GenevaCompileError::new(
            "TCP-флаги пакета не совпали с триггером PA",
        ));
    }
    let Some(action) = tree.action.as_ref() else {
        return Err(GenevaCompileError::new("пустое дерево не даёт плана"));
    };
    match &action.kind {
        GenevaActionKind::Duplicate => Err(GenevaCompileError::new(
            "R2W не отправляет изменённые копии duplicate/tamper. После пересчёта контрольной суммы они могут нарушить соединение.",
        )),
        GenevaActionKind::Fragment {
            segment,
            fragsize,
            overlap,
            in_order,
        } => compile_fragment(
            action, *segment, *fragsize, *overlap, *in_order, payload, plan_id,
        ),
        _ => Err(GenevaCompileError::new(format!(
            "корневое действие {} не поддерживается в R2W. Используйте fragment{{tcp:...}}",
            action_name(&action.kind)
        ))),
    }
}

/// Geneva `fragment{tcp:N:True|False}`: два TCP-сегмента с общей
/// последовательностью. R2OP выражает это `split` без фальшивок.
fn compile_fragment(
    action: &GenevaAction,
    segment: bool,
    fragsize: i32,
    overlap: i32,
    in_order: bool,
    payload: &[u8],
    plan_id: [u8; 16],
) -> Result<String, GenevaCompileError> {
    if !segment {
        return Err(GenevaCompileError::new(
            "fragment{ip:...} не выражается TCP-разрезом R2OP",
        ));
    }
    if action.left.is_some() || action.right.is_some() {
        return Err(GenevaCompileError::new(
            "fragment с правками кусков не выражается: R2OP не даёт отдельный poison на кусок",
        ));
    }
    if overlap != 0 {
        return Err(GenevaCompileError::new(
            "fragment с перекрытием не выражается: нужен seqovl, а не split",
        ));
    }
    if payload.len() < 2 {
        return Err(GenevaCompileError::new(
            "для разреза нужны минимум два байта нагрузки",
        ));
    }
    let split = if fragsize == -1 || fragsize > 0 && fragsize as usize >= payload.len() {
        "hello_middle +0".to_owned()
    } else if fragsize > 0 {
        format!("payload_start +{fragsize}")
    } else {
        return Err(GenevaCompileError::new(
            "fragment{tcp:...} требует положительный размер или -1",
        ));
    };
    Ok(fragment_plan(&split, in_order, plan_id))
}

fn fragment_plan(split: &str, in_order: bool, plan_id: [u8; 16]) -> String {
    let order = if in_order { "forward" } else { "reverse" };
    format!(
        "r2o-plan 1 15\nid {}\nproto tcp tls\ninput tcp-flags PA\nsplit {split}\norder {order}\n",
        hex(&plan_id)
    )
}

/// Проверка конкретного ClientHello и подготовка плана для него.
pub(super) fn compile_plan_for_packet(
    strategy: &GenevaStrategy,
    packet: &[u8],
    plan_id: [u8; 16],
) -> Result<r2o_core::plan_text::CompiledPlan, GenevaCompileError> {
    let view = r2o_core::packet::PacketView::parse(packet)
        .ok_or_else(|| GenevaCompileError::new("неверный IP-пакет"))?;
    if view.fragment & 0x3fff != 0 {
        return Err(GenevaCompileError::new(
            "фрагментированный IP-пакет не поддержан",
        ));
    }
    let tcp = view
        .tcp_segment(packet)
        .ok_or_else(|| GenevaCompileError::new("Geneva требуется TCP-пакет"))?;
    let payload = &packet[tcp.payload];
    let tls = r2o_core::tls::parse(payload);
    if !tls.is_client_hello || tls.extensions_truncated || tls.record_end != Some(payload.len()) {
        return Err(GenevaCompileError::new(
            "требуется полный ClientHello в одном TCP-пакете",
        ));
    }
    compile_strategy(strategy, payload, tcp.wire_flags, plan_id)
}

pub(super) fn compile_strategy(
    strategy: &GenevaStrategy,
    payload: &[u8],
    flags: u16,
    plan_id: [u8; 16],
) -> Result<r2o_core::plan_text::CompiledPlan, GenevaCompileError> {
    let text = compile_text(strategy, payload, flags, plan_id)?;
    let compiled = r2o_core::plan_text::compile_plan(&text)
        .map_err(|error| GenevaCompileError::new(format!("R2OP: {error}")))?;
    // В Windows проверяем более узкий набор, чем validate_runtime_plan в
    // r2o-datapath. Только два неперекрывающихся фрагмента исходной записи.
    let plan = compiled.plan();
    if plan.transport != 6
        || plan.proto != 1
        || plan.input_tcp_flags != Some(0x18)
        || plan.guards != 0
        || plan.splits.len() != 1
        || !plan.fakes.is_empty()
        || !plan.poisons.is_empty()
        || !plan.seq_overlays.is_empty()
        || plan.ipfrag != 0
        || plan.oob_enabled
        || plan.pace_us != 0
        || plan.delay_us != 0
    {
        return Err(GenevaCompileError::new(
            "План несовместим с исполнителем R2W",
        ));
    }
    Ok(compiled)
}

fn action_name(kind: &GenevaActionKind) -> &'static str {
    match kind {
        GenevaActionKind::Tamper(_) => "tamper",
        GenevaActionKind::Duplicate => "duplicate",
        GenevaActionKind::Fragment { .. } => "fragment",
        GenevaActionKind::Drop => "drop",
        GenevaActionKind::Sleep { .. } => "sleep",
        GenevaActionKind::Trace { .. } => "trace",
    }
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}
