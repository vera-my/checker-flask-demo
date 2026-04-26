import random
import pandas as pd
import numpy as np
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import Dataset, DataLoader
import re
import json
import os
from datetime import datetime

# ========== 数据生成器 ==========
class DataGenerator:
    """用于扩充训练数据集的样本生成器"""
    
    def __init__(self):
        self.templates = {
            # 内存泄漏模板
            "memory_leak": [
                "void func_{i}() {{ int* p{i} = new int[100]; /* 泄漏: 未释放 */ }}",
                "int* allocate_{i}() {{ int* ptr = new int({i}0); return ptr; }}",
                "class MyClass_{i} {{ private: int* data; public: MyClass_{i}() {{ data = new int[50]; }} }}",
            ],
            # 缓冲区溢出模板
            "buffer_overflow": [
                "void copy_{i}() {{ char buf[64]; strcpy(buf, \"{long_str}\"); }}",
                "void format_{i}() {{ char out[32]; sprintf(out, \"%s\", input); }}",
            ],
            # 空指针模板
            "null_pointer": [
                "void deref_{i}() {{ int* p = NULL; *p = {i}; }}",
                "void check_{i}() {{ if(ptr == nullptr) return; *ptr = {i}; }}",
            ],
            # 安全代码模板
            "safe_code": [
                "void safe_{i}() {{ std::unique_ptr<int[]> p(new int[100]); /* 自动释放 */ }}",
                "void check_{i}() {{ if(ptr != nullptr) {{ *ptr = {i}; }} }}",
                "void copy_{i}() {{ char buf[256]; strncpy(buf, src, sizeof(buf)-1); }}",
            ],
        }
    
    def generate_samples(self, count_per_type=50):
        """生成指定数量的样本"""
        samples = []
        
        for defect_type in ["memory_leak", "buffer_overflow", "null_pointer"]:
            for i in range(count_per_type):
                template = random.choice(self.templates[defect_type])
                code = template.format(i=i, long_str="A"*100)
                samples.append({
                    "code": code,
                    "label": 1,
                    "type": defect_type
                })
        
        # 生成安全样本
        for i in range(count_per_type):
            template = random.choice(self.templates["safe_code"])
            code = template.format(i=i)
            samples.append({
                "code": code,
                "label": 0,
                "type": "safe"
            })
        
        random.shuffle(samples)
        return samples
    
    def augment_data(self, existing_df, aug_factor=2):
        """数据增强: 变量重命名、代码等价变换"""
        augmented = []
        for _, row in existing_df.iterrows():
            code = row['code']
            # 简单增强: 添加注释、空格变化
            for _ in range(aug_factor):
                aug_code = code
                # 添加随机注释
                if random.random() > 0.5:
                    aug_code = f"// Auto-generated comment {random.randint(1,1000)}\n{code}"
                augmented.append({
                    "code": aug_code,
                    "label": row['label'],
                    "type": row.get('type', 'unknown')
                })
        return pd.DataFrame(augmented)


def build_vocab(codes):
    """构建词汇表"""
    vocab = {"<PAD>": 0, "<UNK>": 1}
    for code in codes:
        tokens = re.findall(r'\w+|[^\w\s]', code)
        for token in tokens:
            if token not in vocab:
                vocab[token] = len(vocab)
    return vocab


class StaticAnalyzer:
    """增强版静态分析器 - 支持多类C++代码缺陷检测"""
    
    def __init__(self):
        # ========== 规则库扩展 (按CWE标准分类) ==========
        self.rules = {
            # CWE-401: 内存泄漏
            "CWE-401 内存泄漏": [
                r"new\s+[^\[\];]+",
                r"malloc\s*\(",
                r"calloc\s*\(",
            ],
            # CWE-120/122: 缓冲区溢出
            "CWE-120 缓冲区溢出": [
                r"strcpy\s*\(",
                r"sprintf\s*\(",
                r"gets\s*\(",
                r"strcat\s*\(",
            ],
            # CWE-476: 空指针解引用
            "CWE-476 空指针解引用": [
                r"(nullptr|NULL)\s*->",
                r"\*\s*(nullptr|NULL)",
            ],
            # CWE-665: 未初始化变量
            "CWE-665 未初始化变量": [
                r"int\s+[a-zA-Z_]\w*\s*;",
                r"float\s+[a-zA-Z_]\w*\s*;",
                r"double\s+[a-zA-Z_]\w*\s*;",
                r"char\s+[a-zA-Z_]\w*\s*\[\s*\d+\s*\]",
            ],
            # CWE-416: 野指针/释放后使用
            "CWE-416 释放后使用": [
                r"delete\s+\w+",
                r"free\s*\(",
            ],
            # CWE-190: 整数溢出
            "CWE-190 整数溢出": [
                r"INT_MAX",
                r"INT_MIN",
                r"sizeof\s*\(",
            ],
            # CWE-775: 资源泄漏
            "CWE-775 资源泄漏": [
                r"fopen\s*\(",
                r"ifstream\s+",
                r"ofstream\s+",
            ],
            # CWE-78: 命令注入风险
            "CWE-78 命令注入风险": [
                r"system\s*\(",
                r"execl\s*\(",
                r"popen\s*\(",
            ],
            # CWE-561: 死代码
            "CWE-561 死代码": [
                r"return\s*;.*?}\s*$",
                r"break\s*;.*?}\s*$",
            ],
            # CWE-398: 代码质量
            "CWE-398 代码质量": [
                r"if\s*\([^)]+\)\s*=\s*[^\=]",
            ],
            # 自定义：线程安全
            "线程安全问题": [
                r"global\s+\w+",
                r"static\s+\w+\s*[^\(]",
            ],
        }

    def analyze(self, code):
        """返回 (是否有缺陷, 缺陷列表)"""
        detected = []
        for defect_type, patterns in self.rules.items():
            for pattern in patterns:
                if re.search(pattern, code, re.MULTILINE):
                    detected.append(defect_type)
                    break
        return (1, detected) if detected else (0, [])

    def get_rule_count(self):
        """返回规则库规模"""
        return sum(len(p) for p in self.rules.values())


def build_vocab(codes):
    vocab = {"<PAD>": 0, "<UNK>": 1}
    for code in codes:
        tokens = re.findall(r'\w+|[^\w\s]', code)
        for token in tokens:
            if token not in vocab:
                vocab[token] = len(vocab)
    return vocab


class CodeDataset(Dataset):
    def __init__(self, codes, labels, vocab, max_len=100):
        self.data = []
        for code, label in zip(codes, labels):
            tokens = re.findall(r'\w+|[^\w\s]', code)
            seq = [vocab.get(t, 1) for t in tokens][:max_len]
            seq += [0] * (max_len - len(seq))
            self.data.append((torch.tensor(seq), torch.tensor(label, dtype=torch.float32)))

    def __len__(self):
        return len(self.data)

    def __getitem__(self, idx):
        return self.data[idx]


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


def train_and_analyze():
    """完整的模型训练与评估流程"""
    print("=" * 60)
    print("C++ 代码缺陷检测系统 - 模型训练")
    print("=" * 60)
    
    # ========== 1. 数据加载与增强 ==========
    df = pd.read_csv("cpp_defect_data.csv")
    print(f"\n[1] 原始数据集: {len(df)} 条样本")
    print(f"    缺陷样本: {sum(df['label']==1)} 条")
    print(f"    安全样本: {sum(df['label']==0)} 条")
    
    # 数据增强
    generator = DataGenerator()
    df_aug = generator.augment_data(df, aug_factor=1)
    print(f"\n[2] 数据增强后: {len(df_aug)} 条样本 (+{len(df_aug)-len(df)})")
    
    # ========== 2. 静态分析规则库评估 ==========
    print("\n" + "=" * 60)
    print("静态分析规则库评估 (Baseline)")
    print("=" * 60)
    analyzer = StaticAnalyzer()
    
    # 详细评估指标
    tp = tn = fp = fn = 0
    for _, row in df.iterrows():
        pred, _ = analyzer.analyze(row['code'])
        actual = row['label']
        if pred == 1 and actual == 1: tp += 1
        elif pred == 0 and actual == 0: tn += 1
        elif pred == 1 and actual == 0: fp += 1
        else: fn += 1
    
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
    
    static_acc = (tp + tn) / len(df)
    print(f"规则库规模: {analyzer.get_rule_count()} 条正则规则")
    print(f"支持缺陷类型: {len(analyzer.rules)} 类")
    print(f"准确率 (Accuracy): {static_acc:.4f}")
    print(f"精确率 (Precision): {precision:.4f}")
    print(f"召回率 (Recall): {recall:.4f}")
    print(f"F1分数: {f1:.4f}")

    print("\n" + "=" * 60)
    print("深度学习模型训练 (Bi-LSTM)")
    print("=" * 60)
    
    # ========== 3. 词汇表构建 ==========
    vocab = build_vocab(df_aug['code'].tolist())
    with open("vocab.json", "w") as f:
        json.dump(vocab, f)
    print(f"\n词汇表规模: {len(vocab)} 个词元")
    
    # ========== 4. 数据集划分 ==========
    dataset = CodeDataset(df_aug['code'].tolist(), df_aug['label'].tolist(), vocab)
    train_size = int(0.7 * len(dataset))
    val_size = int(0.15 * len(dataset))
    test_size = len(dataset) - train_size - val_size
    
    train_data, val_data, test_data = torch.utils.data.random_split(
        dataset, [train_size, val_size, test_size]
    )
    train_loader = DataLoader(train_data, batch_size=32, shuffle=True)
    val_loader = DataLoader(val_data, batch_size=32)
    test_loader = DataLoader(test_data, batch_size=32)
    
    print(f"训练集: {len(train_data)} 条")
    print(f"验证集: {len(val_data)} 条")
    print(f"测试集: {len(test_data)} 条")

    # ========== 5. 模型定义与训练 ==========
    model = DefectNet(len(vocab))
    criterion = nn.BCELoss()
    optimizer = optim.Adam(model.parameters(), lr=0.005)
    scheduler = optim.lr_scheduler.StepLR(optimizer, step_size=5, gamma=0.5)  # 学习率衰减

    epochs = 15
    history = {
        "loss": [], 
        "train_acc": [], 
        "val_acc": [],
        "train_precision": [],
        "train_recall": [],
        "val_precision": [],
        "val_recall": []
    }

    best_val_acc = 0
    best_model_state = None
    
    print(f"\n开始训练 ({epochs} epochs)...")
    for epoch in range(epochs):
        model.train()
        total_loss, correct, tp, fp, fn = 0, 0, 0, 0, 0
        
        for x, y in train_loader:
            optimizer.zero_grad()
            out = model(x)
            loss = criterion(out, y)
            loss.backward()
            optimizer.step()
            total_loss += loss.item()
            
            pred = (out > 0.5).float()
            correct += (pred == y).sum().item()
            tp += ((pred == 1) & (y == 1)).sum().item()
            fp += ((pred == 1) & (y == 0)).sum().item()
            fn += ((pred == 0) & (y == 1)).sum().item()
        
        scheduler.step()
        
        train_acc = correct / len(train_data)
        train_prec = tp / (tp + fp) if (tp + fp) > 0 else 0
        train_rec = tp / (tp + fn) if (tp + fn) > 0 else 0
        
        # 验证集评估
        model.eval()
        val_correct, val_tp, val_fp, val_fn = 0, 0, 0, 0
        with torch.no_grad():
            for x, y in val_loader:
                out = model(x)
                pred = (out > 0.5).float()
                val_correct += (pred == y).sum().item()
                val_tp += ((pred == 1) & (y == 1)).sum().item()
                val_fp += ((pred == 1) & (y == 0)).sum().item()
                val_fn += ((pred == 0) & (y == 1)).sum().item()
        
        val_acc = val_correct / len(val_data)
        val_prec = val_tp / (val_tp + val_fp) if (val_tp + val_fp) > 0 else 0
        val_rec = val_tp / (val_tp + val_fn) if (val_tp + val_fn) > 0 else 0
        
        # 保存最佳模型
        if val_acc > best_val_acc:
            best_val_acc = val_acc
            best_model_state = model.state_dict().copy()
        
        history["loss"].append(total_loss / len(train_loader))
        history["train_acc"].append(train_acc)
        history["val_acc"].append(val_acc)
        history["train_precision"].append(train_prec)
        history["train_recall"].append(train_rec)
        history["val_precision"].append(val_prec)
        history["val_recall"].append(val_rec)
        
        print(f"Epoch {epoch+1:2d}/{epochs} | Loss: {total_loss/len(train_loader):.4f} | "
              f"Train: {train_acc:.4f} | Val: {val_acc:.4f} | LR: {optimizer.param_groups[0]['lr']:.6f}")

    # ========== 6. 测试集最终评估 ==========
    print("\n" + "=" * 60)
    print("测试集最终评估")
    print("=" * 60)
    model.load_state_dict(best_model_state)
    model.eval()
    
    test_correct, test_tp, test_fp, test_fn, test_tn = 0, 0, 0, 0, 0
    all_preds, all_labels = [], []
    
    with torch.no_grad():
        for x, y in test_loader:
            out = model(x)
            pred = (out > 0.5).float()
            test_correct += (pred == y).sum().item()
            test_tp += ((pred == 1) & (y == 1)).sum().item()
            test_fp += ((pred == 1) & (y == 0)).sum().item()
            test_fn += ((pred == 0) & (y == 1)).sum().item()
            test_tn += ((pred == 0) & (y == 0)).sum().item()
            all_preds.extend(pred.cpu().numpy())
            all_labels.extend(y.cpu().numpy())
    
    test_acc = test_correct / len(test_data)
    test_prec = test_tp / (test_tp + test_fp) if (test_tp + test_fp) > 0 else 0
    test_rec = test_tp / (test_tp + test_fn) if (test_tp + test_fn) > 0 else 0
    test_f1 = 2 * test_prec * test_rec / (test_prec + test_rec) if (test_prec + test_rec) > 0 else 0
    
    print(f"测试集准确率: {test_acc:.4f}")
    print(f"测试集精确率: {test_prec:.4f}")
    print(f"测试集召回率: {test_rec:.4f}")
    print(f"测试集F1分数: {test_f1:.4f}")
    print(f"混淆矩阵: TP={test_tp}, TN={test_tn}, FP={test_fp}, FN={test_fn}")

    # ========== 7. 保存结果 ==========
    torch.save(best_model_state, "defect_model.pth")
    training_result = {
        "history": history,
        "static_acc": static_acc,
        "static_precision": precision,
        "static_recall": recall,
        "static_f1": f1,
        "rule_count": analyzer.get_rule_count(),
        "defect_types": list(analyzer.rules.keys()),
        "test_metrics": {
            "accuracy": test_acc,
            "precision": test_prec,
            "recall": test_rec,
            "f1": test_f1
        },
        "training_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "dataset_size": len(df_aug),
        "vocab_size": len(vocab)
    }
    
    with open("training_history.json", "w") as f:
        json.dump(training_result, f, indent=2)
    
    print("\n" + "=" * 60)
    print("训练完成! 模型及评估数据已保存。")
    print("=" * 60)


if __name__ == "__main__":
    train_and_analyze()