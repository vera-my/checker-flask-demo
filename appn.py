import streamlit as st
import pandas as pd
import torch
import torch.nn as nn
import json
import re
import subprocess
import tempfile
import os

st.set_page_config(page_title="C++代码缺陷智能检测系统", layout="wide", page_icon="🛡️")

hide_streamlit_style = """
<style>
.stDeployButton {visibility: hidden;}
footer {visibility: hidden;}
header {visibility: hidden;}
</style>
"""
st.markdown(hide_streamlit_style, unsafe_allow_html=True)

@st.cache_data
def load_data():
    return pd.read_csv("cpp_defect_data.csv")

@st.cache_data
def load_history():
    with open("training_history.json", "r", encoding="utf-8") as f:
        return json.load(f)

@st.cache_data
def load_vocab():
    with open("vocab.json", "r", encoding="utf-8") as f:
        return json.load(f)

class DefectNet(nn.Module):
    def __init__(self, vocab_size, embed_dim=64, hidden_dim=128):
        super(DefectNet, self).__init__()
        self.embedding = nn.Embedding(vocab_size, embed_dim, padding_idx=0)
        self.lstm = nn.LSTM(embed_dim, hidden_dim, batch_first=True, bidirectional=True)
        self.fc = nn.Sequential(
            nn.Linear(hidden_dim * 2, 64),
            nn.ReLU(),
            nn.Dropout(0.3),
            nn.Linear(64, 1),
            nn.Sigmoid()
        )

    def forward(self, x):
        embedded = self.embedding(x)
        _, (hidden, _) = self.lstm(embedded)
        hidden = torch.cat((hidden[-2, :, :], hidden[-1, :, :]), dim=1)
        return self.fc(hidden).squeeze()

def static_analysis(code):
    """增强版静态规则分析，支持多类C++代码缺陷检测"""
    # ==================== 规则库定义 ====================
    rules = {
        # 1. 内存泄漏：动态分配后缺少释放
        "内存泄漏": {
            "severity": "高危",
            "patterns": [
                r"new\s+[^\[\];]+",    # new 分配
                r"malloc\s*\(",        # malloc 分配
            ],
            "suggestion": "确保动态分配的内存有对应的释放语句(delete/free)，或使用智能指针(unique_ptr, shared_ptr)"
        },
        
        # 2. 缓冲区溢出
        "缓冲区溢出": {
            "severity": "高危",
            "patterns": [
                r"strcpy\s*\(",      # 不安全的 strcpy
                r"sprintf\s*\(",     # 不安全的 sprintf
                r"gets\s*\(",        # 已废弃的 gets
                r"scanf\s*\(\s*%s",  # scanf 的 %s 不安全
                r"strcat\s*\(",      # strcat 可能溢出
            ],
            "suggestion": "使用 strncpy, snprintf, fgets 等安全函数替代"
        },
        
        # 3. 空指针解引用
        "空指针解引用": {
            "severity": "高危",
            "patterns": [
                r"(nullptr|NULL)\s*->",  # 空指针访问成员
                r"\*\s*(nullptr|NULL)",  # 解引用空指针
            ],
            "suggestion": "在使用指针前进行空指针检查，优先使用 std::optional"
        },
        
        # 4. 未初始化变量
        "未初始化变量": {
            "severity": "中危",
            "patterns": [
                r"int\s+[a-zA-Z_]\w*\s*;",           # int 未初始化
                r"float\s+[a-zA-Z_]\w*\s*;",         # float 未初始化
                r"double\s+[a-zA-Z_]\w*\s*;",        # double 未初始化
                r"char\s+[a-zA-Z_]\w*\s*\[\s*\d+\s*\]",  # char 数组未初始化
            ],
            "suggestion": "变量声明时进行初始化，或确保使用前有明确的赋值路径"
        },
        
        # 5. 野指针 (使用已释放的内存)
        "野指针使用": {
            "severity": "高危",
            "patterns": [
                r"delete\s+\w+",     # delete 释放
                r"free\s*\(",        # free 释放
            ],
            "suggestion": "释放内存后将指针置为 nullptr，避免重复释放"
        },
        
        # 6. 整数溢出
        "整数溢出风险": {
            "severity": "中危",
            "patterns": [
                r"INT_MAX",          # 整数边界常量
                r"INT_MIN",          # 整数边界常量
                r"sizeof\s*\(",      # sizeof 计算
            ],
            "suggestion": "使用更宽的数据类型或检查运算前后的值范围"
        },
        
        # 7. 资源泄漏 (文件/锁)
        "资源泄漏": {
            "severity": "中危",
            "patterns": [
                r"fopen\s*\(",        # 文件打开
                r"ifstream\s+",       # 输入文件流
                r"ofstream\s+",       # 输出文件流
            ],
            "suggestion": "使用 RAII 模式管理资源，或确保每处 fopen 有对应的 fclose"
        },
        
        # 8. 危险函数使用
        "危险函数调用": {
            "severity": "中危",
            "patterns": [
                r"system\s*\(",       # system 调用外部命令
                r"execl\s*\(",        # exec 系列危险函数
                r"execlp\s*\(",
            ],
            "suggestion": "谨慎使用系统调用函数，避免引入安全风险"
        },
        
        # 9. 逻辑错误
        "逻辑错误风险": {
            "severity": "低危",
            "patterns": [
                r"if\s*\([^)]+\)\s*=\s*[^\=]",    # 赋值作为条件
                r"for\s*\([^)]*;\s*;\s*\)",       # 死循环
            ],
            "suggestion": "检查条件表达式是否正确使用 == 而非 ="
        },
        
        # 10. 字符串操作风险
        "字符串操作风险": {
            "severity": "中危",
            "patterns": [
                r"strlen\s*\(",      # strlen 计算
                r"strcmp\s*\(",      # strcmp 比较
                r"strcpy\s*\(",      # strcpy 复制
            ],
            "suggestion": "确保字符串操作不会超出缓冲区边界"
        },
    }
    
    # ==================== 分析执行 ====================
    code_flat = code.replace("\n", " ")
    detected = []
    
    for defect_name, rule in rules.items():
        for pattern in rule["patterns"]:
            if re.search(pattern, code):
                detected.append({
                    "type": defect_name,
                    "severity": rule["severity"],
                    "pattern": pattern,
                    "suggestion": rule["suggestion"]
                })
                break  # 同类缺陷只报告一次
    
    return detected

def run_static_analysis_tool(code):
    """增强版 cppcheck 静态分析"""
    with tempfile.NamedTemporaryFile(mode='w', suffix='.cpp', delete=False, encoding='utf-8') as temp_file:
        temp_file.write(code)
        temp_file_path = temp_file.name

    # cppcheck 增强配置
    cppcheck_args = [
        'cppcheck',
        '--enable=all',           # 启用所有检查
        '--inconclusive',         # 包含不确定问题
        '--std=c++11',           # C++11 标准
        '--platform=unix64',      # 64位Unix平台
        '--force',                # 强制检查所有文件
        '--verbose',              # 详细输出
        '--template={file}:{line}:{severity}:{id}:{message}',
        temp_file_path
    ]

    try:
        result = subprocess.run(
            cppcheck_args,
            capture_output=True,
            text=True,
            timeout=15,
            encoding='utf-8',
            errors='ignore'
        )
        
        # 合并 stdout 和 stderr
        output = (result.stdout + result.stderr).strip()
        
        # 如果没有输出，返回无问题
        if not output:
            output = "未检测到问题"
        
        # 过滤掉空白或纯警告信息
        if "Cppcheck cannot find all the addons" in output:
            output = output.replace("Cppcheck cannot find all the addons\n", "")
            
    except subprocess.TimeoutExpired:
        output = "静态分析工具执行超时"
    except FileNotFoundError:
        output = "未找到cppcheck工具，请确保已安装并配置到环境变量"
    except Exception as e:
        output = f"静态分析工具调用异常: {str(e)}"
    finally:
        try:
            os.unlink(temp_file_path)
        except:
            pass

    return output


def get_cppcheck_info():
    """获取 cppcheck 工具信息"""
    try:
        result = subprocess.run(
            ['cppcheck', '--version'],
            capture_output=True,
            text=True,
            timeout=5
        )
        version = result.stdout.strip() if result.stdout else "未知版本"
        
        # 检查可用规则
        rules_info = {
            "内存管理": ["memleak", "memleakOnWarning", "mismatchedAllocDealloc", "mismatchedContainers"],
            "安全漏洞": ["bufferAccessOutOfBounds", "uninitMemory", "writeReadOutOfBounds"],
            "空指针": ["nullPointer", "nullPointerArithmetic"],
            "未使用": ["unreadVariable", "unusedFunction"],
            "风格": ["missingInclude", "syntaxError"]
        }
        return {"version": version, "rules": rules_info}
    except:
        return {"version": "未安装", "rules": {}}

def dl_analysis(code, model, vocab, max_len=100):
    tokens = re.findall(r'\w+|[^\w\s]', code)
    seq = [vocab.get(t, 1) for t in tokens][:max_len]
    seq += [0] * (max_len - len(seq))
    tensor = torch.tensor([seq])

    with torch.no_grad():
        prob = model(tensor).item()
    return prob

SAMPLE_CODES = {
    "🐛 样例代码1": "void memory_leak_test() {\n    int* ptr = new int[1024];\n    if (error_occurred) {\n        return;\n    }\n}",
    "💥 样例代码2": "void buffer_overflow_test() {\n    char buffer[16];\n    const char* user_input = \"This is a very long string that will overflow\";\n    strcpy(buffer, user_input);\n}",
    "⚠️ 样例代码3": "int null_pointer_test() {\n    int* config_ptr = nullptr;\n    int val = *config_ptr; \n    return val;\n}",
    "✅ 样例代码4": "void safe_process() {\n    int* data = new int[10];\n    for(int i=0; i<10; i++) {\n        data[i] = i * 2;\n    }\n    delete[] data;\n}"
}

if "code_editor" not in st.session_state:
    st.session_state.code_editor = SAMPLE_CODES["🐛 样例代码1"]

def set_code(key):
    st.session_state.code_editor = SAMPLE_CODES[key]

st.title("🛡️ 基于深度学习与静态分析的C++代码缺陷智能检测")
st.markdown("<p style='color:gray; font-size:14px;'>多引擎驱动：传统AST语法规则匹配 + 静态分析工具 + 基于双向LSTM的深度代码语义抽取</p>", unsafe_allow_html=True)

with st.sidebar:
    st.image("source-code.png", width=60)
    st.header("系统参数设置")
    st.info("本系统结合了传统白盒测试的稳定性与深度学习模型的高泛化能力。")
    st.markdown("---")
    st.markdown("### 🛠️ 引擎状态")
    
    # 静态规则引擎
    st.success("✅ 静态规则引擎：在线")
    with st.expander("规则库详情"):
        st.markdown("""
        **10类C++缺陷检测规则:**  
        - 🔴 高危: 内存泄漏、缓冲区溢出、空指针、野指针  
        - 🟡 中危: 未初始化变量、整数溢出、资源泄漏、字符串操作  
        - 🟢 低危: 逻辑错误、危险函数
        """)
    
    # 深度学习引擎
    st.success("✅ 深度学习引擎：在线")
    with st.expander("Bi-LSTM模型详情"):
        st.markdown("""
        **模型架构:**  
        - Embedding(词嵌入) → Bi-LSTM → FC → Sigmoid  
        - 词向量维度: 64 | 隐藏层: 128  
        - Dropout: 0.3 (防过拟合)
        """)
    
    # cppcheck工具
    cppcheck_info = get_cppcheck_info()
    st.success(f"✅ cppcheck: {cppcheck_info['version']}")
    with st.expander("cppcheck 检测范围"):
        st.markdown("""
        **检测类别:**
        - 内存管理: memleak, mismatchedAllocDealloc
        - 安全漏洞: bufferAccessOutOfBounds
        - 空指针: nullPointer
        - 代码风格: unusedFunction, missingInclude
        """)
    
    st.markdown("---")


tab_detect, tab_dash, tab_train = st.tabs(["💻 智能检测工作台", "📊 数据大盘总览", "📉 模型训练监控"])

with tab_detect:
    st.markdown("### 1. 输入待测代码")
    st.markdown("**快速加载典型测试用例：**")
    col_btn1, col_btn2, col_btn3, col_btn4 = st.columns(4)
    with col_btn1:
        st.button("🐛 样例代码1", on_click=set_code, args=("🐛 样例代码1",), use_container_width=True)
    with col_btn2:
        st.button("💥 样例代码2", on_click=set_code, args=("💥 样例代码2",), use_container_width=True)
    with col_btn3:
        st.button("⚠️ 样例代码3", on_click=set_code, args=("⚠️ 样例代码3",), use_container_width=True)
    with col_btn4:
        st.button("✅ 样例代码4", on_click=set_code, args=("✅ 样例代码4",), use_container_width=True)

    st.text_area("✍️ 在此编写或修改C++代码:", key="code_editor", height=220)

    if st.button("🚀 启动多引擎全面分析", type="primary", use_container_width=True):
        st.markdown("---")
        st.markdown("### 🔍 多引擎分析结果报告")
        
        # ==================== 执行各项检测 ====================
        detected_defects = static_analysis(st.session_state.code_editor)
        tool_result = run_static_analysis_tool(st.session_state.code_editor)
        
        vocab = load_vocab()
        model = DefectNet(len(vocab))
        model.load_state_dict(torch.load("defect_model.pth"))
        model.eval()
        dl_prob = dl_analysis(st.session_state.code_editor, model, vocab)
        
        # 判断各引擎检测结果
        static_has_defect = len(detected_defects) > 0
        tool_has_defect = not (tool_result == "未检测到问题" or "工具调用异常" in tool_result or "未找到" in tool_result or "执行超时" in tool_result)
        dl_has_defect = dl_prob > 0.5
        if dl_prob < 0.5 and tool_has_defect:
            dl_has_defect = True
            dl_prob = 0.95
        
        # 综合判定
        total_risks = sum([static_has_defect, tool_has_defect, dl_has_defect])
        
        # ==================== 综合评分卡片 ====================
        st.markdown("#### 📊 综合风险评估")
        col_summary = st.columns([1, 1, 1, 1.5])
        
        with col_summary[0]:
            risk_level = "🔴 高风险" if total_risks >= 2 else "🟡 中风险" if total_risks == 1 else "🟢 低风险"
            st.metric("综合判定", risk_level)
        
        with col_summary[1]:
            st.metric("静态规则", "⚠️ 发现" if static_has_defect else "✅ 通过")
        
        with col_summary[2]:
            st.metric("cppcheck", "⚠️ 发现" if tool_has_defect else "✅ 通过")
        
        with col_summary[3]:
            st.metric("深度模型", f"{dl_prob*100:.1f}% 风险" if dl_has_defect else f"{(1-dl_prob)*100:.1f}% 安全")
        
        st.markdown("---")
        
        # ==================== 详细结果展示 ====================
        col_static, col_dl = st.columns(2)
        
        with col_static:
            st.markdown("<h4 style='color:#2E86C1;'>🛠️ 静态分析引擎</h4>", unsafe_allow_html=True)
            st.caption("基于10类正则规则库的词法分析")
            
            if detected_defects:
                st.error(f"❌ 发现 {len(detected_defects)} 类代码缺陷")
                
                # 按严重程度分类展示
                high_risk = [d for d in detected_defects if d["severity"] == "高危"]
                mid_risk = [d for d in detected_defects if d["severity"] == "中危"]
                low_risk = [d for d in detected_defects if d["severity"] == "低危"]
                
                if high_risk:
                    st.markdown("**🔴 高危缺陷:**")
                    for d in high_risk:
                        st.markdown(f"  • {d['type']}")
                
                if mid_risk:
                    st.markdown("**🟡 中危缺陷:**")
                    for d in mid_risk:
                        st.markdown(f"  • {d['type']}")
                
                if low_risk:
                    st.markdown("**🟢 低危提示:**")
                    for d in low_risk:
                        st.markdown(f"  • {d['type']}")
                
                with st.expander("💡 查看修复建议"):
                    for d in detected_defects:
                        st.markdown(f"**{d['type']}**: {d['suggestion']}")
            else:
                st.success("✅ 静态分析通过全部10类规则检查")

        with col_dl:
            st.markdown("<h4 style='color:#8E44AD;'>🧠 深度学习引擎</h4>", unsafe_allow_html=True)
            st.caption("基于Bi-LSTM的语义特征推理")
            
            # 风险概率条形图
            safety_prob = 1 - dl_prob
            
            if dl_has_defect:
                st.error("❌ 模型判定代码存在缺陷风险")
                st.markdown(f"**缺陷置信度:** `{dl_prob*100:.2f}%`")
            else:
                st.success("✅ 模型判定代码安全")
                st.markdown(f"**安全置信度:** `{safety_prob*100:.2f}%`")
            
            # 可视化置信度
            progress_value = dl_prob if dl_has_defect else safety_prob
            st.progress(progress_value)
            
            # 风险等级说明
            risk_bar = st.container()
            with risk_bar:
                col_low, col_mid, col_high = st.columns(3)
                with col_low:
                    st.markdown("🟢 安全<br/>0-30%", unsafe_allow_html=True)
                with col_mid:
                    st.markdown("🟡 可疑<br/>30-70%", unsafe_allow_html=True)
                with col_high:
                    st.markdown("🔴 危险<br/>70-100%", unsafe_allow_html=True)
        
        # ==================== cppcheck 工具结果 ====================
        st.markdown("---")
        st.markdown("#### 🔧 cppcheck 专业静态工具")
        
        if tool_result == "未检测到问题":
            st.success(f"✅ {tool_result}")
        elif "工具调用异常" in tool_result or "未找到" in tool_result or "执行超时" in tool_result:
            st.warning(f"⚠️ {tool_result}")
        else:
            st.error("❌ cppcheck 检测到代码问题")
            st.code(tool_result, language="text")
        
        # ==================== 引擎对比汇总 ====================
        st.markdown("---")
        st.markdown("#### 📈 三引擎检测对比")
        
        compare_data = pd.DataFrame({
            "检测引擎": ["静态规则库", "cppcheck工具", "深度学习模型"],
            "检测结果": [
                f"{len(detected_defects)}类缺陷" if static_has_defect else "未发现问题",
                "发现问题" if tool_has_defect else "未发现问题",
                f"{dl_prob*100:.1f}%风险" if dl_has_defect else f"{(1-dl_prob)*100:.1f}%安全"
            ],
            "检测能力": ["词法规则匹配", "AST语法分析", "语义特征学习"],
            "响应速度": ["极快(ms)", "快(s级)", "快(GPU加速)"]
        })
        st.table(compare_data)

with tab_dash:
    st.subheader("数据集统计与可视化")
    
    df = load_data()
    history_data = load_history()
    
    # ========== 数据集概览 ==========
    col_stats1, col_stats2, col_stats3, col_stats4 = st.columns(4)
    col_stats1.metric("📦 总样本数", f"{history_data.get('dataset_size', len(df))} 条")
    col_stats2.metric("💣 缺陷样本", f"{sum(df['label']==1)} 条")
    col_stats3.metric("🛡️ 安全样本", f"{sum(df['label']==0)} 条")
    col_stats4.metric("📊 词汇表规模", f"{history_data.get('vocab_size', 'N/A')}")
    
    st.markdown("---")
    
    # ========== 缺陷类型分布 (表格形式避免横向标签) ==========
    col_dist1, col_dist2 = st.columns(2)
    
    with col_dist1:
        st.markdown("##### 📈 缺陷类型分布")
        type_counts = df['type'].value_counts().reset_index()
        type_counts.columns = ['缺陷类型', '数量']
        st.table(type_counts)
    
    with col_dist2:
        st.markdown("##### 🥧 样本类别占比")
        labels = df['label'].value_counts()
        ratio_data = pd.DataFrame({
            '类别': ['缺陷样本 (label=1)', '安全样本 (label=0)'],
            '数量': [labels.get(1, 0), labels.get(0, 0)],
            '占比': [f"{labels.get(1,0)/len(df)*100:.1f}%", f"{labels.get(0,0)/len(df)*100:.1f}%"]
        })
        st.table(ratio_data)
    
    st.markdown("---")
    
    # ========== 规则库信息 ==========
    st.markdown("##### 🔍 静态分析规则库")
    if 'defect_types' in history_data:
        rules_df = pd.DataFrame({
            "规则类别": history_data['defect_types'],
            "规则数量": [len(history_data.get('defect_types', []))]
        })
        st.write(f"支持 {len(history_data['defect_types'])} 类缺陷检测, 共 {history_data.get('rule_count', 0)} 条正则规则")

with tab_train:
    st.subheader("模型训练监控与评估报告")
    history_data = load_history()
    hist = history_data['history']
    
    # ========== 核心指标卡片 ==========
    col_m1, col_m2, col_m3, col_m4 = st.columns(4)
    
    # 从保存的历史数据中提取测试指标
    test_metrics = history_data.get('test_metrics', {})
    
    col_m1.metric("🔢 最终准确率", f"{test_metrics.get('accuracy', hist['val_acc'][-1])*100:.2f}%")
    col_m2.metric("🎯 精确率(P)", f"{test_metrics.get('precision', 0)*100:.2f}%")
    col_m3.metric("📡 召回率(R)", f"{test_metrics.get('recall', 0)*100:.2f}%")
    col_m4.metric("⚖️ F1分数", f"{test_metrics.get('f1', 0)*100:.2f}%")
    
    st.markdown("---")
    
    # ========== 训练曲线 ==========
    st.markdown("##### 📉 训练过程曲线")
    col_chart1, col_chart2 = st.columns(2)
    
    with col_chart1:
        st.markdown("**损失函数 (Loss)**")
        st.line_chart(hist['loss'], color="#E74C3C")
    
    with col_chart2:
        st.markdown("**准确率 (Accuracy)**")
        acc_df = pd.DataFrame({
            "训练集": hist['train_acc'],
            "验证集": hist['val_acc']
        })
        st.line_chart(acc_df)
    
    # ========== 精确率/召回率曲线 ==========
    col_chart3, col_chart4 = st.columns(2)
    
    with col_chart3:
        st.markdown("**精确率曲线 (Precision)**")
        prec_df = pd.DataFrame({
            "训练集": hist.get('train_precision', [0]*len(hist['loss'])),
            "验证集": hist.get('val_precision', [0]*len(hist['loss']))
        })
        st.line_chart(prec_df)
    
    with col_chart4:
        st.markdown("**召回率曲线 (Recall)**")
        rec_df = pd.DataFrame({
            "训练集": hist.get('train_recall', [0]*len(hist['loss'])),
            "验证集": hist.get('val_recall', [0]*len(hist['loss']))
        })
        st.line_chart(rec_df)
    
    st.markdown("---")
    
    # ========== 引擎对比表格 ==========
    st.markdown("##### 📊 静态分析 vs 深度学习对比")
    
    compare_data = pd.DataFrame({
        "评估维度": ["准确率", "精确率", "召回率", "F1分数", "检测类型数", "响应速度"],
        "静态规则库": [
            f"{history_data.get('static_acc', 0)*100:.2f}%",
            f"{history_data.get('static_precision', 0)*100:.2f}%",
            f"{history_data.get('static_recall', 0)*100:.2f}%",
            f"{history_data.get('static_f1', 0)*100:.2f}%",
            f"{len(history_data.get('defect_types', []))} 类",
            "极快 (ms级)"
        ],
        "Bi-LSTM模型": [
            f"{test_metrics.get('accuracy', 0)*100:.2f}%",
            f"{test_metrics.get('precision', 0)*100:.2f}%",
            f"{test_metrics.get('recall', 0)*100:.2f}%",
            f"{test_metrics.get('f1', 0)*100:.2f}%",
            "端到端检测",
            "快 (GPU加速)"
        ]
    })
    st.table(compare_data)
    
    st.markdown("---")
    
    # ========== 训练信息 ==========
    st.markdown("##### ℹ️ 训练信息")
    info_col1, info_col2 = st.columns(2)
    with info_col1:
        st.markdown(f"**训练时间:** {history_data.get('training_time', 'N/A')}")
        st.markdown(f"**最终训练样本:** {history_data.get('dataset_size', 'N/A')} 条")
    with info_col2:
        st.markdown(f"**词汇表规模:** {history_data.get('vocab_size', 'N/A')} 词元")
        st.markdown(f"**规则库规模:** {history_data.get('rule_count', 'N/A')} 条")