import React, { useState } from 'react';
import { FaEye, FaEyeSlash } from 'react-icons/fa';
import './SecretInput.css';

/**
 * Поле ввода с кнопкой-глазом.
 * Открытый глаз — значение скрыто точками (нажми, чтобы показать).
 * Перечёркнутый глаз — значение видно (нажми, чтобы скрыть).
 */
const SecretInput = ({ className = 'input-futuristic', autoComplete = 'off', ...props }) => {
  const [visible, setVisible] = useState(false);

  return (
    <div className="secret-input">
      <input
        {...props}
        type={visible ? 'text' : 'password'}
        className={className}
        autoComplete={autoComplete}
        spellCheck={false}
      />
      <button
        type="button"
        className="secret-input-toggle"
        onClick={() => setVisible((v) => !v)}
        aria-label={visible ? 'Скрыть' : 'Показать'}
        title={visible ? 'Скрыть' : 'Показать'}
      >
        {visible ? <FaEyeSlash /> : <FaEye />}
      </button>
    </div>
  );
};

export default SecretInput;
